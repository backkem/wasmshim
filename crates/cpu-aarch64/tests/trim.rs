//! Trimming: a CPU gives back its decoded code pages (the node's count of them falls), the
//! threads of its address space keep sharing one cache, and the code runs as before, decoded
//! again. The one test of its process, as the count is the node's.

use wasmshim_aarch64::Cpu;
use wasmshim_aarch64::asm::assemble_bytes;
use wasmshim_cpu::{CpuContext, Event, GuestCpu, GuestMemory, PAGE_SIZE, PagedMemory, Perms};

const CODE: u64 = 0x1_0000;
const F: u64 = CODE + PAGE_SIZE;

#[test]
fn a_trimmed_cpu_gives_back_its_code_and_runs_the_same() {
    let mut mem = PagedMemory::new();
    mem.map(CODE, 2 * PAGE_SIZE, Perms::RX).unwrap();
    mem.poke(CODE, &assemble_bytes("bl 0x11000; svc #0", CODE).unwrap())
        .unwrap();
    mem.poke(F, &assemble_bytes("mov x0, #5; ret", F).unwrap())
        .unwrap();
    let mut cpu = Cpu::new();
    let run = |cpu: &mut dyn GuestCpu, mem: &mut PagedMemory| {
        cpu.set_pc(CODE);
        let before = cpu.retired();
        let ev = cpu.run_until_event(mem, 1000);
        assert!(matches!(ev, Event::Syscall(_)), "{ev:?}");
        let CpuContext::A64(ctx) = cpu.context();
        (ctx.x[0], cpu.retired() - before)
    };
    assert_eq!(run(&mut cpu, &mut mem), (5, 4));
    // A thread made now (`clone`), as a thread is made by a running one.
    let mut thread = cpu.duplicate();
    let (pages, bytes) = cpu.code_cache_pages();
    assert_eq!(pages, 2, "two code pages decoded");
    assert!(bytes >= 4 * 1024, "{bytes}");
    // The thread shares the cache: running it decodes nothing more.
    assert_eq!(run(thread.as_mut(), &mut mem), (5, 4));
    assert_eq!(cpu.code_cache_pages().0, 2);

    cpu.trim();
    assert_eq!(cpu.code_cache_pages().0, 0, "trimmed for both threads");
    assert_eq!(run(thread.as_mut(), &mut mem), (5, 4));
    assert_eq!(cpu.code_cache_pages().0, 2, "decoded again, once, for both");
    assert_eq!(run(&mut cpu, &mut mem), (5, 4));
    assert_eq!(cpu.code_cache_pages().0, 2);
}
