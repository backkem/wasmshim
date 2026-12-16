//! `/proc/sys/kernel/random/boot_id` and `uuid` (drivers/char/random.c, `proc_do_uuid`, Linux
//! 6.6): `boot_id` is a version 4 UUID made at its first read and the same for the life of the
//! machine; `uuid` is a new one at each read. Both are shown as `%pU` with a newline. The bytes
//! come from the host's entropy, so a machine that reads neither draws nothing for them.

mod support;

use support::*;
use wasmshim_linux_abi::consts::open::O_RDONLY;

fn read(g: &mut Guest, path: &str) -> String {
    let fd = g.open(path, O_RDONLY);
    assert!(fd >= 0, "{path}: {fd}");
    let text = String::from_utf8(g.read_vec(fd, 64)).unwrap();
    g.close(fd);
    text
}

/// A version 4 UUID in `%pU`'s form, with its newline.
fn is_uuid_v4(s: &str) -> bool {
    let Some(s) = s.strip_suffix('\n') else {
        return false;
    };
    let groups: Vec<&str> = s.split('-').collect();
    groups.iter().map(|g| g.len()).eq([8, 4, 4, 4, 12])
        && s.chars()
            .all(|c| c == '-' || c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        && groups[2].starts_with('4')
        && groups[3].starts_with(['8', '9', 'a', 'b'])
}

#[test]
fn boot_id_is_one_and_uuid_is_new_at_each_read() {
    run(|g| {
        let dir = g.open("/proc/sys/kernel/random", O_RDONLY);
        assert!(dir >= 0, "{dir}");
        let mut names: Vec<String> = g.list_dir(dir).into_iter().map(|(n, _)| n).collect();
        names.sort();
        assert!(
            names.ends_with(&["boot_id".into(), "uuid".into()]),
            "{names:?}"
        );
        let id = read(g, "/proc/sys/kernel/random/boot_id");
        assert!(is_uuid_v4(&id), "{id:?}");
        assert_eq!(read(g, "/proc/sys/kernel/random/boot_id"), id);
        let (a, b) = (
            read(g, "/proc/sys/kernel/random/uuid"),
            read(g, "/proc/sys/kernel/random/uuid"),
        );
        assert!(is_uuid_v4(&a) && is_uuid_v4(&b), "{a:?} {b:?}");
        assert_ne!(a, b);
        assert_ne!(a, id);
        // Another process of the machine reads the same boot.
        let child = g.fork(move |g| {
            let mine = read(g, "/proc/sys/kernel/random/boot_id");
            g.exit(i32::from(mine != id));
        });
        assert_eq!(g.wait4(child, 0), (child, 0));
    });
}

/// 16 bytes of `getrandom` after `before` ran.
fn random_after(before: fn(&mut Guest)) -> Vec<u8> {
    Machine::default()
        .run(move |g| {
            before(g);
            let buf = g.alloc(16);
            assert_eq!(g.syscall(Sysno::getrandom, &[buf, 16, 0]), 16);
            let bytes = g.bytes(buf, 16usize);
            g.write_all(1, &bytes);
        })
        .stdout
}

#[test]
fn only_a_read_draws_entropy() {
    let nothing = random_after(|_| {});
    // A stat and a listing open nothing: the generator is where it was.
    assert_eq!(
        random_after(|g| {
            assert_eq!(g.stat("/proc/sys/kernel/random/boot_id").0, 0);
            assert_eq!(g.stat("/proc/sys/kernel/random/uuid").0, 0);
        }),
        nothing
    );
    assert_ne!(
        random_after(|g| {
            read(g, "/proc/sys/kernel/random/boot_id");
        }),
        nothing
    );
}
