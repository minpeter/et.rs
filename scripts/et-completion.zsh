#compdef et et1 etctl

_et_saved_sessions() {
    local -a sessions
    local f base
    for f in ~/.et/sessions/*(N.); do
        base="${f:t}"
        case "$base" in
            *.creds|*.framing|*.gone) continue ;;
        esac
        sessions+=("$base")
    done
    _describe 'saved session' sessions
}

_et_control_sessions() {
    local -a sessions
    local f
    for f in ~/.et/control/*.sock(N=); do
        sessions+=("${f:t:r}")
    done
    _describe 'control session' sessions
}

_etctl_keys() {
    local -a keys
    keys=(
        enter return tab esc escape space bs backspace del delete ins insert
        up down left right home end pgup pageup pgdn pagedown
        f1 f2 f3 f4 f5 f6 f7 f8 f9 f10 f11 f12
        interrupt int intr eof '^c' '^d' '^z'
    )
    _describe 'key' keys
}

_etctl() {
    local -a verbs
    verbs=(
        'open:Start a control session in the background (idempotent)'
        'kill:Force-stop a session daemon'
        'run:Run a command and capture verbatim output + exit code'
        'read:Read session output (non-destructive)'
        'expect:Wait for a pattern in session output'
        'write:Inject raw input bytes (no newline)'
        'writeln:Inject a line (or hidden password)'
        'key:Inject named keys (arrows, interrupt, eof, ...)'
        'wait:Wait until session output goes quiet'
        'resize:Set terminal size'
        'sniff:Tap the byte exchange (sent + received)'
        'observe:Watch the live screen (read-only)'
        'attach:Attach interactively (Ctrl-] to detach)'
        'sessions:List control and saved sessions'
        'info:Show session status'
        'gc:Remove dead session sockets and idle sessions'
        'help:Show help for etctl or a subcommand'
    )

    local curcontext="$curcontext" state line
    _arguments -C \
        '(-h --help)'{-h,--help}'[Show overview help]' \
        '(-v --version)'{-v,--version}'[Print etctl version]' \
        '1:command:->cmd' \
        '*::arg:->args'

    case "$state" in
        cmd)
            _describe 'etctl command' verbs
            ;;
        args)
            case "$line[1]" in
                help)
                    _describe 'etctl command' verbs
                    ;;
                sessions)
                    _arguments '(-h --help)'{-h,--help}'[Print help]'
                    ;;
                gc)
                    _arguments \
                        '(-h --help)'{-h,--help}'[Print help]' \
                        '--idle=[Also end live sessions idle longer than duration]::duration:' \
                        '--force[Stop idle sessions immediately without graceful EOF]'
                    ;;
                open)
                    _arguments \
                        '(-h --help)'{-h,--help}'[Print help]' \
                        '1:session name:_et_control_sessions' \
                        '2:host:_hosts' \
                        '*:et option:_et_client'
                    ;;
                info)
                    _arguments \
                        '(-h --help)'{-h,--help}'[Print help]' \
                        '1:session:_et_control_sessions'
                    ;;
                kill)
                    _arguments \
                        '(-h --help)'{-h,--help}'[Print help]' \
                        '--wait=-[Block until the session has ended]::seconds:' \
                        '1:session:_et_control_sessions'
                    ;;
                read)
                    _arguments \
                        '(-h --help)'{-h,--help}'[Print help]' \
                        '--cursor=[Start at byte offset N]:cursor' \
                        '--strip[Remove ANSI escape sequences]' \
                        '--follow[Tail new output until interrupted]' \
                        '--timeout=[Wait up to S seconds for new output]:seconds' \
                        '1:session:_et_control_sessions'
                    ;;
                sniff)
                    _arguments \
                        '(-h --help)'{-h,--help}'[Print help]' \
                        '--cursor=[Start at byte offset N]:cursor' \
                        '--tail[Start at the current head]' \
                        '--follow[Keep streaming until interrupted]' \
                        '1:session:_et_control_sessions'
                    ;;
                wait)
                    _arguments \
                        '(-h --help)'{-h,--help}'[Print help]' \
                        '--idle=[Required quiet period in seconds]:seconds' \
                        '--timeout=[Seconds before giving up]:seconds' \
                        '1:session:_et_control_sessions'
                    ;;
                write)
                    _arguments \
                        '(-h --help)'{-h,--help}'[Print help]' \
                        '1:session:_et_control_sessions' \
                        '2:text:'
                    ;;
                writeln)
                    _arguments \
                        '(-h --help)'{-h,--help}'[Print help]' \
                        '--secret[Read hidden input without echo]' \
                        '1:session:_et_control_sessions' \
                        '2:text:'
                    ;;
                key)
                    _arguments \
                        '(-h --help)'{-h,--help}'[Print help]' \
                        '1:session:_et_control_sessions' \
                        '*:key:_etctl_keys'
                    ;;
                run)
                    _arguments \
                        '(-h --help)'{-h,--help}'[Print help]' \
                        '--timeout=[Seconds before giving up]:seconds' \
                        '--framing=[Run framing mode]:mode:(auto osc133 mark)' \
                        '1:session:_et_control_sessions' \
                        '2:command:'
                    ;;
                expect)
                    _arguments \
                        '(-h --help)'{-h,--help}'[Print help]' \
                        '--timeout=[Seconds before giving up]:seconds' \
                        '--from-start[Scan retained scrollback too]' \
                        '--exact[Match literal substring instead of regex]' \
                        '--cursor=[Scan output from byte offset N]:cursor' \
                        '1:session:_et_control_sessions' \
                        '2:pattern:'
                    ;;
                resize)
                    _arguments \
                        '(-h --help)'{-h,--help}'[Print help]' \
                        '1:session:_et_control_sessions' \
                        '2:rows:' \
                        '3:cols:'
                    ;;
                attach|observe)
                    _arguments \
                        '(-h --help)'{-h,--help}'[Print help]' \
                        '--cursor=[Start at byte offset N]:cursor' \
                        '--tail[Start at the current head]' \
                        '--no-resize[Do not match session size to this terminal]' \
                        '1:session:_et_control_sessions'
                    ;;
            esac
            ;;
    esac
}

_et_client() {
    local -a simple_flags
    local -a flags

    simple_flags=(
        '-N[Do not run a remote command]'
        '-T[Run the remote command without a pty]'
        '-t[Request a pty]'
        '-c[Cipher spec for the bootstrap ssh]:cipher'
        '-f[Background after the session is up]'
        '-h[Print help]'
        '-p[Remote sshd port]:port'
        '-r[Reverse tunnel]:tunnel'
        '-R[OpenSSH remote forward]:forward'
        '-L[OpenSSH local forward]:forward'
        '-D[Dynamic SOCKS forward]:bind_port'
        '-W[Stdio forward]:hostport'
        '-u[Username]:username:_users'
        '-l[Remote username]:username:_users'
        '*-v[Increase log verbosity]'
        '-X[Enable untrusted X11 forwarding]'
        '-Y[Enable trusted X11 forwarding]'
        '-x[Disable X11 forwarding]'
        '-e[Escape character]:char'
        '-k[Client keepalive duration in seconds]:seconds'
        '*-i[Identity file for the bootstrap ssh]:file:_files'
        '-j[Jump host]:host:_hosts'
        '-J[Jump host]:host:_hosts'
        '-F[SSH config file]:file:_files'
        '*-o[Session option]:option'
        '-M[Put client into master mode for connection sharing]'
        '-S[Control socket path for connection sharing]:socket:_files'
        '-O[Control an active connection sharing master]:command:(check forward cancel exit stop)'
        '-G[Print resolved configuration]'
        '-V[Print OpenSSH-compatible version]'
    )
    flags=(
        '--help[Print help]'
        '--version[Print version]'
        '--verbose=[Log verbosity; overrides repeatable -v]:level'
        '--command=[Run command on connect and exit]:command'
        '--forward-ssh-agent[Forward ssh-agent socket]'
        '--jumphost=[Jumphost between localhost and destination]:host:_hosts'
        '--jport=[Jumphost machine port]:port'
        '--kill-other-sessions[Kill all old sessions belonging to the user]'
        '--logtostdout[Write log to stdout]'
        '--no-terminal[Do not create a terminal]'
        '--no-pty[Run command on pipes instead of a pty]'
        '*--tunnel=[Local port forward]:tunnel'
        '*--reversetunnel=[Reverse port forward]:tunnel'
        '*--dynamic=[Dynamic SOCKS port forward]:bind_port'
        '--stdio-forward=[Forward stdio to host:port]:hostport'
        '--port=[Remote machine etserver port]:port'
        '--silent[Disable logging]'
        '--serverfifo=[Communicate to etserver on matching fifo name]:fifo:_files'
        '--ssh-socket=[SSH-agent socket to forward]:socket:_files'
        '--username=[Username]:username:_users'
        '--noexit[Used with --command to not exit after command is run]'
        '--jserverfifo=[Communicate to jumphost on matching fifo name]:fifo:_files'
        '--macserver[Set when connecting to a macOS server]'
        '--winserver[Set when connecting to a Windows server]'
        '--remote-shell=[Remote login shell grammar]:shell:(posix cmd powershell)'
        '--keepalive=[Client keepalive duration in seconds]:seconds'
        '--logdir=[Base directory for log files]:directory:_files -/'
        '--telemetry=[Accepted for compatibility; ignored]:bool:(true false)'
        '--terminal-path=[Path to etterminal on server side]:path:_files'
        '*--ssh-option=[Options to pass down to ssh -o]:option'
        '--ssh-config=[Read only this absolute SSH config file or none]:file:_files'
        '--no-ssh-config[Do not read user or system SSH configuration]'
        '--flow-control=[Bound terminal output]:mode:(none backpressure discard)'
        '--disconnect-timeout=[Per-session disconnect timeout in minutes]:minutes'
        '--close-on-hangup[Terminate remote session on local hangup]'
        '--ctl[Start a backgrounded control session]'
        '--ctl-socket=[Custom local control socket path]:socket:_files'
        '--name=[Choose a saved or control session name]:name'
        '--attach=[Reattach a saved session]:session:_et_saved_sessions'
        '--kill=[End a saved remote session]:session:_et_saved_sessions'
        '--list[List saved sessions]'
        '--no-persist[Do not save session credentials]'
    )

    _arguments -s \
        $simple_flags \
        $flags \
        '*:host:_hosts'
}

_et() {
    if [[ "$service" == etctl ]]; then
        _etctl "$@"
    else
        _et_client "$@"
    fi
}

_et "$@"
