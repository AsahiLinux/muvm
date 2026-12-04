use std::fs::File;
use std::io::Read;
use std::os::fd::AsFd;
use std::panic::catch_unwind;
use std::process::{Command, ExitCode};
use std::{cmp, env, fs, thread};

use anyhow::{anyhow, Context, Result};
use muvm::guest::atspi::{bind_atspi_socket, run_atspi_bridge};
use muvm::guest::box64::setup_box;
use muvm::guest::bridge::common::{bridge_loop, bridge_loop_with_listenfd};
use muvm::guest::bridge::pipewire::{pipewire_sock_path, PipeWireProtocolHandler};
use muvm::guest::bridge::x11::{start_x11bridge, X11ProtocolHandler};
use muvm::guest::fex::setup_fex;
use muvm::guest::hidpipe::start_hidpipe;
use muvm::guest::mount::mount_filesystems;
use muvm::guest::net::configure_network;
use muvm::guest::server::server_main;
use muvm::guest::socket::setup_socket_proxy;
use muvm::guest::user::{setup_input_udev_rule, setup_user};
use muvm::guest::x11::setup_x11_forwarding;
use muvm::utils::env::get_var_if_exists;
use muvm::utils::launch::{Emulator, GuestConfiguration, PULSE_SOCKET};
use nix::unistd::{Gid, Uid};
use rustix::process::{getrlimit, setrlimit, Resource};

const KRUN_CONFIG: &str = "KRUN_CONFIG";

fn parse_config(config_path: String) -> Result<GuestConfiguration> {
    let mut config_file = File::open(&config_path)?;
    let mut config_buf = Vec::new();
    config_file.read_to_end(&mut config_buf)?;
    fs::remove_file(config_path).context("Unable to delete temporary muvm configuration file")?;
    if let Ok(krun_config_path) = env::var(KRUN_CONFIG) {
        fs::remove_file(krun_config_path)
            .context("Unable to delete temporary krun configuration file")?;
        // SAFETY: We are single-threaded at this point
        env::remove_var(KRUN_CONFIG);
    }
    // SAFETY: We are single-threaded at this point
    env::remove_var("KRUN_WORKDIR");
    Ok(serde_json::from_slice::<GuestConfiguration>(&config_buf)?)
}

fn main() -> Result<ExitCode> {
    env_logger::init();

    let binary_path = env::args().next().context("arg0")?;
    let bb = binary_path.split('/').next_back().context("arg0 split")?;
    match bb {
        "muvm-configure-network" => return configure_network().map(|()| ExitCode::SUCCESS),
        "muvm-pwbridge" => {
            bridge_loop_with_listenfd::<PipeWireProtocolHandler>(pipewire_sock_path);
            return Ok(ExitCode::SUCCESS);
        },
        "muvm-x11bridge" => {
            bridge_loop_with_listenfd::<X11ProtocolHandler>(|| "/tmp/.X11-unix/X1".to_owned());
            return Ok(ExitCode::SUCCESS);
        },
        "muvm-hidpipe" => {
            let config_path =
                env::var("MUVM_REMOTE_CONFIG").context("expected MUVM_REMOTE_CONFIG to be set")?;
            let options = parse_config(config_path)?;
            let uid = options.uid;
            start_hidpipe(uid);
            return Ok(ExitCode::SUCCESS);
        },
        "muvm-remote" => {
            let rt = tokio::runtime::Runtime::new().unwrap();
            let config_path =
                env::var("MUVM_REMOTE_CONFIG").context("expected MUVM_REMOTE_CONFIG to be set")?;
            let options = parse_config(config_path)?;
            return rt.block_on(server_main(
                options.command.command,
                options.command.command_args,
            ));
        },
        _ => { /* continue with all-in-one mode */ },
    }

    if let Ok(val) = env::var("__X11BRIDGE_DEBUG") {
        start_x11bridge(val.parse()?);
        return Ok(ExitCode::SUCCESS);
    }

    let config_path = env::args()
        .nth(1)
        .context("expected configuration file path")?;
    let options = parse_config(config_path)?;

    {
        const ESYNC_RLIMIT_NOFILE: u64 = 524288;
        // Raise RLIMIT_NOFILE. This is required for wine's esync to work.
        // See https://github.com/lutris/docs/blob/master/HowToEsync.md
        // See https://github.com/zfigura/wine/blob/esync/README.esync
        let mut rlim = getrlimit(Resource::Nofile);
        rlim.maximum = if let Some(maximum) = rlim.maximum {
            Some(cmp::max(maximum, ESYNC_RLIMIT_NOFILE))
        } else {
            Some(ESYNC_RLIMIT_NOFILE)
        };
        rlim.current = rlim.maximum;
        setrlimit(Resource::Nofile, rlim).context("Failed to raise `RLIMIT_NOFILE`")?;
    }

    if let Err(err) = mount_filesystems(options.merged_rootfs) {
        return Err(err).context("Failed to mount filesystems, bailing out");
    }

    // Use the correct TTY, which fixes pty issues etc. (/dev/console cannot be a controlling tty)
    let console = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(false)
        .open("/dev/hvc0")?;
    rustix::stdio::dup2_stdin(console.as_fd())?;
    rustix::stdio::dup2_stdout(console.as_fd())?;
    rustix::stdio::dup2_stderr(console.as_fd())?;

    if let Err(err) = setup_input_udev_rule(Uid::from(options.uid)) {
        eprintln!("Failed to set up the udev rule for virtual input devices: {err:#}");
    }

    const DEFAULT_UDEVD_PATH: &str = match std::option_env!("MUVM_UDEVD_PATH") {
        Some(path) => path,
        None => "/usr/lib/systemd/systemd-udevd",
    };
    Command::new(
        get_var_if_exists("MUVM_UDEVD_PATH")
            .unwrap_or_else(|| Ok(DEFAULT_UDEVD_PATH.to_owned()))?,
    )
    .spawn()
    .context("Failed to execute `systemd-udevd` as a child process")?;
    // SAFETY: We are single-threaded at this point
    env::remove_var("MUVM_UDEVD_PATH");

    if let Some(emulator) = options.emulator {
        match emulator {
            Emulator::Box => setup_box()?,
            Emulator::Fex => setup_fex()?,
        };
    } else {
        #[cfg(target_arch = "aarch64")]
        if let Err(err) = setup_fex() {
            eprintln!("Error setting up FEX in binfmt_misc: {err}");
            eprintln!("Failed to find or configure FEX, falling back to Box64");

            if let Err(err) = setup_box() {
                eprintln!("Error setting up Box64 in binfmt_misc: {err}");
                eprintln!("No emulators were configured, x86 emulation may not work");
            }
        }
    }

    for init_command in options.init_commands {
        let code = Command::new(&init_command)
            .current_dir(&options.cwd)
            .spawn()
            .with_context(|| format!("Failed to execute init command {init_command:?}"))?
            .wait()?;
        if !code.success() {
            return Err(anyhow!("Executing `{}` failed", init_command.display()));
        }
    }

    configure_network()?;

    let run_path = match setup_user(Uid::from(options.uid), Gid::from(options.gid)) {
        Ok(p) => p,
        Err(err) => return Err(err).context("Failed to set up user, bailing out"),
    };

    let atspi_listener = options.atspi_socket.as_deref().and_then(|path| {
        bind_atspi_socket(path)
            .inspect_err(|err| {
                eprintln!("Failed to set up AT-SPI bridge, accessibility will not work: {err:#}");
            })
            .ok()
    });

    let pulse_path = run_path.join("pulse");
    std::fs::create_dir(&pulse_path)
        .context("Failed to create `pulse` directory in `XDG_RUNTIME_DIR`")?;
    let pulse_path = pulse_path.join("native");
    setup_socket_proxy(pulse_path, PULSE_SOCKET)?;

    if let Some(host_display) = options.host_display {
        setup_x11_forwarding(run_path, &host_display)?;
    }

    let uid = options.uid;
    thread::spawn(move || {
        if catch_unwind(|| start_hidpipe(uid)).is_err() {
            eprintln!("hidpipe thread crashed, input device passthrough will no longer function");
        }
    });

    thread::spawn(|| {
        if catch_unwind(|| bridge_loop::<PipeWireProtocolHandler>(&pipewire_sock_path())).is_err() {
            eprintln!("pwbridge thread crashed, pipewire passthrough will no longer function");
        }
    });

    let rt = tokio::runtime::Runtime::new().unwrap();
    if let Some(listener) = atspi_listener {
        rt.spawn(run_atspi_bridge(listener));
    }

    // Init commands may connect to AT-SPI before the guest server starts.
    for init_command in options.user_init_commands {
        let code = Command::new(&init_command)
            .current_dir(&options.cwd)
            .spawn()?
            .wait()?;
        if !code.success() {
            return Err(anyhow!("Executing `{}` failed", init_command.display()));
        }
    }

    rt.block_on(async { server_main(options.command.command, options.command.command_args).await })
}
