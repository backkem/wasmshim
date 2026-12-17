//! What the boot loader gives the kernel: `/proc/cmdline` (proc(5): the command line, then a
//! newline) and `/proc/bootconfig` (Documentation/admin-guide/bootconfig.rst: `key = "value"`
//! lines, a key's values joined by `, `). Both are empty unless the embedder sets them.

mod support;

use support::*;
use wasmshim_linux::Config;
use wasmshim_linux_abi::consts::open::O_RDONLY;

fn read(g: &mut Guest, path: &str) -> String {
    let fd = g.open(path, O_RDONLY);
    assert!(fd >= 0, "{path}: {fd}");
    let text = String::from_utf8(g.read_vec(fd, 4096)).unwrap();
    g.close(fd);
    text
}

#[test]
fn both_are_empty_by_default() {
    run(|g| {
        assert_eq!(read(g, "/proc/cmdline"), "\n");
        assert_eq!(read(g, "/proc/bootconfig"), "");
        g.exit(0);
    });
}

#[test]
fn both_say_what_the_boot_loader_gave() {
    let m = Machine {
        config: Config {
            cmdline: "console=hvc0 loglevel=7 androidboot.hardware=board".into(),
            bootconfig: vec![
                ("androidboot.hardware".into(), vec!["board".into()]),
                ("kernel.list".into(), vec!["a".into(), "b c".into()]),
                ("quoted".into(), vec!["say \"hi\"".into()]),
            ],
            ..Machine::default().config
        },
        ..Machine::default()
    };
    let out = m.run(|g| {
        assert_eq!(
            read(g, "/proc/cmdline"),
            "console=hvc0 loglevel=7 androidboot.hardware=board\n"
        );
        assert_eq!(
            read(g, "/proc/bootconfig"),
            "androidboot.hardware = \"board\"\nkernel.list = \"a\", \"b c\"\nquoted = 'say \"hi\"'\n"
        );
        g.exit(0);
    });
    assert_eq!(out.status, wasmshim_linux::ExitStatus::Code(0));
}
