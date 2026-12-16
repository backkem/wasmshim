//! Names of anonymous memory (`prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, start, len, name)`, as
//! kernel/sys.c and mm/madvise.c have it, `Documentation/filesystems/proc.rst` for the maps):
//!
//! * `/proc/<pid>/maps` shows a named mapping as `[anon:<name>]`; naming part of a mapping
//!   splits it, and mappings merge again only with the same name (or none).
//! * A name is printable ASCII but for `[`, `]`, `\`, `$` and `` ` ``, at most 79 bytes; the
//!   start is page-aligned and the length rounds up to pages. A null name takes names away.
//! * A file's mapping or shared memory is `EBADF`; a part of the range no mapping covers is
//!   `ENOMEM`, the mapped parts named all the same.
//! * The name goes with the memory: `fork` keeps it, `mremap` moves it, `munmap` of a part
//!   leaves the rest named; a new mapping in its place has none.

mod support;

use support::*;
use wasmshim_linux_abi::consts::map::*;
use wasmshim_linux_abi::consts::mremap::MREMAP_MAYMOVE;
use wasmshim_linux_abi::consts::open::*;
use wasmshim_linux_abi::consts::prctl::*;
use wasmshim_linux_abi::consts::prot::*;

const PAGE: u64 = 4096;

/// `pages` of anonymous memory with a page unmapped on each side, so that no neighbour merges
/// with them.
fn anon(g: &mut Guest, pages: u64) -> u64 {
    let a = g.mmap(
        0,
        (pages + 2) * PAGE,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    );
    assert!(a > 0, "{a}");
    let a = a as u64;
    assert_eq!(g.syscall(Sysno::munmap, &[a, PAGE]), 0);
    assert_eq!(g.syscall(Sysno::munmap, &[a + (pages + 1) * PAGE, PAGE]), 0);
    a + PAGE
}

fn name(g: &mut Guest, start: u64, len: u64, name: Option<&str>) -> i64 {
    let p = name.map_or(0, |n| g.cstr(n));
    g.syscall(
        Sysno::prctl,
        &[PR_SET_VMA, PR_SET_VMA_ANON_NAME, start, len, p],
    )
}

/// The lines of `/proc/self/maps` for mappings in `[start, end)`.
fn maps(g: &mut Guest, start: u64, end: u64) -> Vec<String> {
    let fd = g.open("/proc/self/maps", O_RDONLY);
    let text = String::from_utf8(g.read_vec(fd, 1 << 16)).unwrap();
    g.close(fd);
    text.lines()
        .filter(|l| {
            let (s, rest) = l.split_once('-').unwrap();
            let e = rest.split_once(' ').unwrap().0;
            let (s, e) = (
                u64::from_str_radix(s, 16).unwrap(),
                u64::from_str_radix(e, 16).unwrap(),
            );
            s < end && e > start
        })
        .map(str::to_owned)
        .collect()
}

/// A maps line as Linux prints it: the name, if any, from column 74.
fn line(start: u64, end: u64, perms: &str, name: &str) -> String {
    let l = format!("{start:08x}-{end:08x} {perms} 00000000 00:00 0");
    if name.is_empty() {
        l
    } else {
        format!("{l:<73}{name}")
    }
}

#[test]
fn a_name_shows_in_the_maps_and_splits_and_merges_mappings() {
    run(|g| {
        let a = anon(g, 3);
        let (b, c, end) = (a + PAGE, a + 2 * PAGE, a + 3 * PAGE);
        assert_eq!(maps(g, a, end), [line(a, end, "rw-p", "")]);

        assert_eq!(name(g, b, PAGE, Some("scudo:primary")), 0);
        assert_eq!(
            maps(g, a, end),
            [
                line(a, b, "rw-p", ""),
                line(b, c, "rw-p", "[anon:scudo:primary]"),
                line(c, end, "rw-p", ""),
            ]
        );

        // The same name over the whole range: one mapping again. A length rounds up to pages.
        assert_eq!(name(g, a, 2 * PAGE + 1, Some("scudo:primary")), 0);
        assert_eq!(
            maps(g, a, end),
            [line(a, end, "rw-p", "[anon:scudo:primary]")]
        );

        // Another name for the first page; then names taken away, and one mapping as at first.
        assert_eq!(name(g, a, PAGE, Some("stack_and_tls:42")), 0);
        assert_eq!(
            maps(g, a, end),
            [
                line(a, b, "rw-p", "[anon:stack_and_tls:42]"),
                line(b, end, "rw-p", "[anon:scudo:primary]"),
            ]
        );
        assert_eq!(name(g, a, 3 * PAGE, None), 0);
        assert_eq!(maps(g, a, end), [line(a, end, "rw-p", "")]);

        // A name of nothing is a name.
        assert_eq!(name(g, a, PAGE, Some("")), 0);
        assert_eq!(maps(g, a, b), [line(a, b, "rw-p", "[anon:]")]);
    });
}

#[test]
fn names_and_ranges_are_checked_as_linux_checks_them() {
    run(|g| {
        let a = anon(g, 2);
        let longest = "n".repeat(79);
        assert_eq!(name(g, a, PAGE, Some(&longest)), 0, "79 bytes");
        assert_eq!(name(g, a, PAGE, Some(&"n".repeat(80))), -EINVAL, "80 bytes");
        for bad in ["a[b", "a]b", "a\\b", "a$b", "a`b", "tab\tb", "\u{7f}", "é"] {
            assert_eq!(name(g, a, PAGE, Some(bad)), -EINVAL, "{bad:?}");
        }
        assert_eq!(
            maps(g, a, a + PAGE),
            [line(a, a + PAGE, "rw-p", &format!("[anon:{longest}]"))]
        );

        // The name is read first: a bad pointer is EFAULT even with a bad start.
        let args = [PR_SET_VMA, PR_SET_VMA_ANON_NAME, a + 1, PAGE, 8];
        assert_eq!(g.syscall(Sysno::prctl, &args), -EFAULT);
        assert_eq!(
            name(g, a + 1, PAGE, Some("x")),
            -EINVAL,
            "a start not on a page"
        );
        assert_eq!(
            name(g, a, u64::MAX, Some("x")),
            -EINVAL,
            "a length that rounds to 0"
        );
        assert_eq!(name(g, a, 0, Some("x")), 0, "nothing to name");
        assert_eq!(name(g, !(PAGE - 1), 2 * PAGE, Some("x")), -EINVAL, "a wrap");
        let other = [PR_SET_VMA, 1, a, PAGE, 0];
        assert_eq!(g.syscall(Sysno::prctl, &other), -EINVAL, "another setting");
    });
}

#[test]
fn files_shared_memory_and_holes_are_refused() {
    run(|g| {
        let fd = g.open("/tmp/f", O_CREAT | O_RDWR);
        g.write_all(fd, &[1; 4096]);
        let file = g.mmap(0, PAGE, PROT_READ, MAP_PRIVATE, fd, 0) as u64;
        assert_eq!(
            name(g, file, PAGE, Some("x")),
            -EBADF,
            "a private file mapping"
        );
        let shared = g.mmap(
            0,
            PAGE,
            PROT_READ | PROT_WRITE,
            MAP_SHARED | MAP_ANONYMOUS,
            -1,
            0,
        ) as u64;
        assert_eq!(name(g, shared, PAGE, Some("x")), -EBADF, "shared memory");

        // A hole in the middle: ENOMEM, both sides named.
        let a = anon(g, 3);
        assert_eq!(g.syscall(Sysno::munmap, &[a + PAGE, PAGE]), 0);
        assert_eq!(name(g, a, 3 * PAGE, Some("x")), -ENOMEM);
        assert_eq!(
            maps(g, a, a + 3 * PAGE),
            [
                line(a, a + PAGE, "rw-p", "[anon:x]"),
                line(a + 2 * PAGE, a + 3 * PAGE, "rw-p", "[anon:x]"),
            ]
        );
    });
}

#[test]
fn the_name_goes_with_the_memory() {
    run(|g| {
        let a = anon(g, 4);
        assert_eq!(name(g, a, 4 * PAGE, Some("moved")), 0);

        // fork: the child's copy keeps it.
        let pid = g.fork(move |c| {
            let ok = maps(c, a, a + 4 * PAGE) == [line(a, a + 4 * PAGE, "rw-p", "[anon:moved]")];
            c.exit(if ok { 0 } else { 1 });
        });
        assert_eq!(g.wait4(pid, 0), (pid, 0), "the child sees the name");

        // munmap of a part: the rest stays named.
        assert_eq!(g.syscall(Sysno::munmap, &[a + 3 * PAGE, PAGE]), 0);
        // mremap moves it: a page mapped where it would grow makes it move, and the part it
        // grew by is the same mapping.
        let blocker = g.mmap(
            a + 3 * PAGE,
            PAGE,
            PROT_READ,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
            -1,
            0,
        );
        assert_eq!(blocker, (a + 3 * PAGE) as i64);
        let to = g.syscall(Sysno::mremap, &[a, 3 * PAGE, 4 * PAGE, MREMAP_MAYMOVE]);
        assert!(to > 0 && to as u64 != a, "{to}");
        let to = to as u64;
        assert_eq!(
            maps(g, to, to + 4 * PAGE),
            [line(to, to + 4 * PAGE, "rw-p", "[anon:moved]")]
        );
        assert_eq!(
            maps(g, a, a + 3 * PAGE),
            [] as [String; 0],
            "nothing left behind"
        );

        // A new mapping in its place has no name.
        let fixed = g.mmap(
            to,
            PAGE,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
            -1,
            0,
        );
        assert_eq!(fixed, to as i64);
        assert_eq!(
            maps(g, to, to + 4 * PAGE),
            [
                line(to, to + PAGE, "rw-p", ""),
                line(to + PAGE, to + 4 * PAGE, "rw-p", "[anon:moved]"),
            ]
        );
    });
}
