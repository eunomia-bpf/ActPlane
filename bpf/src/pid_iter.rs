//! Initial-namespace pids for the Linux 5.10-6.0 engine.
//!
//! The legacy engine keys its maps by `bpf_get_current_pid_tgid()`, which is the
//! pid in the initial PID namespace. A runtime inside a child namespace (WSL2,
//! containers) only knows namespace pids, so the pids it seeds must be translated
//! first. The 6.1+ engine translates in the kernel (`pidns.bpf.h`) and never
//! reaches this code.

use std::io;

use aya::maps::HashMap;
use aya::programs::Iter;
use aya::{Btf, EbpfLoader};

/// Slots in the iterator's `want` array (`MAX_WANT` in `pid_iter.bpf.c`).
const MAX_WANT: usize = 4;

#[repr(align(8))]
struct Aligned<T: ?Sized>(T);
static OBJECT: &Aligned<[u8]> =
    &Aligned(*include_bytes!(concat!(env!("OUT_DIR"), "/pid_iter.bpf.o")));

fn fail(what: &str, e: &dyn std::fmt::Display) -> io::Error {
    io::Error::other(format!("pid iterator: {what}: {e}"))
}

/// The initial-namespace pid of each process in `pids`, in order. `ns` is the
/// nsfs inode of the caller's PID namespace (`runtime_pidns_ino()`).
///
/// One task walk covers every pid, so this runs once, before the engine starts
/// following any process: no cache is needed and the pid cannot be reused
/// in between.
pub(crate) fn initial_pids(ns: u32, pids: &[i32]) -> io::Result<Vec<i32>> {
    let found = lookup(ns, pids)?;
    pids.iter()
        .zip(found)
        .map(|(&pid, kernel)| {
            kernel.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("pid {pid} is not a live process in PID namespace pid:[{ns}]"),
                )
            })
        })
        .collect()
}

fn lookup(ns: u32, pids: &[i32]) -> io::Result<Vec<Option<i32>>> {
    if pids.len() > MAX_WANT {
        return Err(io::Error::other(format!(
            "pid iterator: at most {MAX_WANT} pids at a time"
        )));
    }
    let mut want = [0i32; MAX_WANT];
    want[..pids.len()].copy_from_slice(pids);

    let mut loader = EbpfLoader::new();
    loader.override_global("target_ns", &ns, true);
    loader.override_global("want", &want, true);
    let mut bpf = loader
        .load(&OBJECT.0)
        .map_err(|e| fail("load object", &e))?;
    let btf = Btf::from_sys_fs().map_err(|e| fail("read kernel BTF", &e))?;
    let program: &mut Iter = bpf
        .program_mut("dump_pids")
        .ok_or_else(|| io::Error::other("pid iterator: program missing"))?
        .try_into()
        .map_err(|e| fail("program type", &e))?;
    program.load("task", &btf).map_err(|e| fail("load", &e))?;
    let id = program.attach().map_err(|e| fail("attach", &e))?;
    let link = program.take_link(id).map_err(|e| fail("link", &e))?;
    // Reading the iterator walks the tasks as the reader, whose namespace level
    // decides which pid is recorded. It prints nothing; the walk fills the map.
    let mut file = link.into_file().map_err(|e| fail("open", &e))?;
    io::copy(&mut file, &mut io::sink())?;

    let map = bpf
        .map("pids")
        .ok_or_else(|| io::Error::other("pid iterator: map missing"))?;
    let map: HashMap<_, u32, i32> = HashMap::try_from(map).map_err(|e| fail("map type", &e))?;
    Ok(pids
        .iter()
        .map(|&pid| {
            u32::try_from(pid)
                .ok()
                .and_then(|key| map.get(&key, 0).ok())
        })
        .collect())
}
