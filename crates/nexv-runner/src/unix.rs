use super::{Redactor, Values, private_variable, supervise};
use anyhow::{Result, ensure};
use nexv_crypto::LockedBuffer;
use nix::{
    errno::Errno,
    spawn::{PosixSpawnAttr, PosixSpawnFileActions, PosixSpawnFlags, posix_spawnp},
    sys::{
        signal::{SigSet, Signal, kill, killpg},
        wait::{WaitStatus, waitpid},
    },
    unistd::{Pid, pipe},
};
use signal_hook::{
    consts::{SIGHUP, SIGINT, SIGTERM},
    iterator::Signals,
};
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::IsTerminal,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::ffi::OsStringExt,
    },
    thread,
};
use zeroize::Zeroizing;

fn environment(values: &Values) -> Result<LockedBuffer> {
    let mut inherited = Vec::new();
    for (name, value) in std::env::vars_os() {
        let raw = Zeroizing::new(value.into_vec());
        if name
            .to_str()
            .is_some_and(|s| private_variable(s) || values.contains_key(s))
        {
            continue;
        }
        inherited.push((name.into_vec(), raw));
    }
    let vars = inherited
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_slice()))
        .chain(values.iter().map(|(k, v)| (k.as_bytes(), v.expose())));
    let size = vars.clone().map(|(k, v)| k.len() + v.len() + 2).sum();
    let mut block = LockedBuffer::new(size)?;
    let mut tail = block.expose_mut();
    for (key, value) in vars {
        for part in [key, b"=", value, b"\0"] {
            let (dst, next) = tail.split_at_mut(part.len());
            dst.copy_from_slice(part);
            tail = next;
        }
    }
    Ok(block)
}

fn redirect(actions: &mut PosixSpawnFileActions, dst: i32) -> Result<(File, OwnedFd)> {
    let (reader, writer) = pipe()?;
    ensure!(
        reader.as_raw_fd() > 2 && writer.as_raw_fd() > 2,
        "missing standard file descriptor"
    );
    actions.add_dup2(writer.as_raw_fd(), dst)?;
    actions.add_close(reader.as_raw_fd())?;
    actions.add_close(writer.as_raw_fd())?;
    Ok((reader.into(), writer))
}

fn spawn(argv: &[String], values: &Values, group: bool) -> Result<(Pid, File, File)> {
    let arguments = argv
        .iter()
        .map(|v| CString::new(v.as_bytes()))
        .collect::<Result<Vec<_>, _>>()?;
    let env = environment(values)?;
    let envp = env
        .expose()
        .split_inclusive(|&v| v == 0)
        .map(CStr::from_bytes_with_nul)
        .collect::<Result<Vec<_>, _>>()?;
    let mut actions = PosixSpawnFileActions::init()?;
    let (stdout, _stdout_writer) = redirect(&mut actions, 1)?;
    let (stderr, _stderr_writer) = redirect(&mut actions, 2)?;
    let mut attr = PosixSpawnAttr::init()?;
    let mut flags =
        PosixSpawnFlags::POSIX_SPAWN_SETSIGDEF | PosixSpawnFlags::POSIX_SPAWN_SETSIGMASK;
    let mut signals = SigSet::empty();
    for sig in [
        Signal::SIGINT,
        Signal::SIGTERM,
        Signal::SIGHUP,
        Signal::SIGPIPE,
    ] {
        signals.add(sig);
    }
    attr.set_sigdefault(&signals)?;
    attr.set_sigmask(&SigSet::empty())?;
    if group {
        flags |= PosixSpawnFlags::POSIX_SPAWN_SETPGROUP;
        attr.set_pgroup(Pid::from_raw(0))?;
    }
    attr.set_flags(flags)?;
    // Only borrowed pointers to the locked block reach posix_spawnp.
    let pid = posix_spawnp(&arguments[0], &actions, &attr, &arguments, &envp)?;
    Ok((pid, stdout, stderr))
}

fn wait(pid: Pid) -> Result<i32> {
    loop {
        match waitpid(pid, None) {
            Ok(WaitStatus::Exited(_, code)) => return Ok(code),
            Ok(WaitStatus::Signaled(_, sig, _)) => return Ok(128 + sig as i32),
            Err(Errno::EINTR) | Ok(_) => {}
            Err(e) => return Err(e.into()),
        }
    }
}

pub(super) fn start(argv: &[String], values: Values, redactor: &Redactor) -> Result<i32> {
    // Interactive children need the foreground terminal group to read stdin.
    let group = !std::io::stdin().is_terminal();
    let mut signals = Signals::new([SIGINT, SIGTERM, SIGHUP])?;
    let handle = signals.handle();
    let (pid, stdout, stderr) = spawn(argv, &values, group)?;
    drop(values);
    thread::scope(|scope| {
        scope.spawn(move || {
            for raw in signals.forever() {
                if let Ok(sig) = Signal::try_from(raw) {
                    let _ = if group {
                        killpg(pid, sig)
                    } else {
                        kill(pid, sig)
                    };
                }
            }
        });
        supervise(redactor, stdout, stderr, || {
            let result = wait(pid);
            handle.close();
            result
        })
    })
}
