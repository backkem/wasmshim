//! A test embedder of the node: it runs programs of its own with
//! [`wasmshim_linux_node::run_program`], one after another in one instance, its standard streams
//! served by [`wasmshim_linux_node::Stdio`]. Built for wasm32-wasip2 and run under `wasmshim-run`
//! by `crates/linux-run/tests/run_program.rs`, with an image whose `/prog` reads its standard input
//! once, writes what it read and exits with its count. Prints `ok <what>` for each check that holds
//! and `FAIL <what>: <why>` for each that does not; its run fails if any did.

#[cfg(target_family = "wasm")]
mod component {
    // The export macro's glue needs unsafe (raw ABI); the code of this module does not.
    #![allow(unsafe_code)]

    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    use wasip3::clocks::monotonic_clock;
    use wasmshim_linux_node::{Loop, NodeExt, Stdio, run_program};

    /// The program's streams: input given at once, output kept, input typed later.
    #[derive(Default)]
    struct Io {
        input: RefCell<Vec<u8>>,
        out: RefCell<Vec<u8>>,
        typed: RefCell<Vec<u8>>,
        ended: Cell<bool>,
    }

    impl Stdio for Io {
        fn write(&self, _err: bool, data: &[u8]) {
            self.out.borrow_mut().extend_from_slice(data);
        }
        fn read(&self, buf: &mut [u8]) -> usize {
            let mut input = self.input.borrow_mut();
            let n = buf.len().min(input.len());
            buf[..n].copy_from_slice(&input[..n]);
            input.drain(..n);
            n
        }
        fn typed(&self) -> (Vec<u8>, bool) {
            (
                std::mem::take(&mut *self.typed.borrow_mut()),
                self.ended.get(),
            )
        }
    }

    /// The embedder's hooks: its streams, and the loop kept so typing can wake it.
    #[derive(Default)]
    struct Ext {
        io: Rc<Io>,
        wake: RefCell<Option<Rc<Loop>>>,
    }

    impl NodeExt for Ext {
        fn start_devices(
            &self,
            _kernel: &Rc<RefCell<wasmshim_linux::Kernel>>,
            shared: &Rc<Loop>,
        ) -> Result<bool, String> {
            *self.wake.borrow_mut() = Some(shared.clone());
            Ok(false)
        }
        fn stdio(&self) -> Option<Rc<dyn Stdio>> {
            Some(self.io.clone())
        }
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|a| (*a).to_owned()).collect()
    }

    fn out(ext: &Ext) -> String {
        String::from_utf8_lossy(&ext.io.out.borrow()).into_owned()
    }

    /// Runs the checks; answers how many failed.
    async fn checks() -> usize {
        let mut failed = 0;
        let mut say = |what: &str, ok: bool, why: String| {
            if ok {
                println!("ok {what}");
            } else {
                println!("FAIL {what}: {why}");
                failed += 1;
            }
        };

        // Twice in one instance, its input given at once.
        for round in ["first", "second"] {
            let ext = Rc::new(Ext::default());
            ext.io.input.borrow_mut().extend_from_slice(b"abc");
            let status = run_program(ext.clone(), &args(&["--", "/prog"])).await;
            let o = out(&ext);
            say(
                &format!("{round} run: status and output"),
                status == Ok(3) && o == "abc",
                format!("{status:?}, {o:?}"),
            );
        }

        // No input: the program reads the end.
        let ext = Rc::new(Ext::default());
        let status = run_program(ext.clone(), &args(&["--", "/prog"])).await;
        say("no input", status == Ok(0), format!("{status:?}"));

        // With a terminal, a line typed after the program waits for it: the loop is woken.
        let ext = Rc::new(Ext::default());
        let typist = ext.clone();
        wit_bindgen::spawn_local(async move {
            monotonic_clock::wait_until(monotonic_clock::now() + 10_000_000).await;
            typist.io.typed.borrow_mut().extend_from_slice(b"xy\n");
            if let Some(l) = typist.wake.borrow().as_ref() {
                l.wake.notify();
            }
        });
        let status = run_program(ext.clone(), &args(&["--console", "--", "/prog"])).await;
        let o = out(&ext);
        say(
            "a line typed later",
            status == Ok(3) && o.matches("xy").count() == 2,
            format!("{status:?}, {o:?}"),
        );

        // With a terminal whose input has ended: the program reads the end.
        let ext = Rc::new(Ext::default());
        ext.io.ended.set(true);
        let status = run_program(ext.clone(), &args(&["--console", "--", "/prog"])).await;
        say(
            "a terminal whose input ended",
            status == Ok(0),
            format!("{status:?}"),
        );

        // The node's own failures are errors, and the instance goes on.
        let status = run_program(Rc::new(Ext::default()), &args(&["--no-such-option"])).await;
        say("a bad option", status.is_err(), format!("{status:?}"));
        let status = run_program(Rc::new(Ext::default()), &args(&["--", "/nope"])).await;
        say(
            "no such program",
            status.as_ref().is_err_and(|e| e.contains("/nope")),
            format!("{status:?}"),
        );
        failed
    }

    struct Check;

    impl wasip3::exports::cli::run::Guest for Check {
        async fn run() -> Result<(), ()> {
            if checks().await == 0 { Ok(()) } else { Err(()) }
        }
    }

    wasip3::cli::command::export!(Check);
}
