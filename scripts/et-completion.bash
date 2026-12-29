# Bash completions for et, et1, and etctl (et.rs / Eternal Terminal).  -*- shell-script -*-

_et_saved_sessions() {
    local f base
    for f in "$HOME/.et/sessions"/*; do
        [[ -f "$f" ]] || continue
        base="${f##*/}"
        case "$base" in
            *.creds|*.framing|*.gone) continue ;;
        esac
        printf '%s\n' "$base"
    done
}

_et_control_sessions() {
    local f base
    for f in "$HOME/.et/control"/*.sock; do
        [[ -S "$f" ]] || continue
        base="${f##*/}"
        printf '%s\n' "${base%.sock}"
    done
}

_et() {
    local cur prev words cword
    _init_completion || return

    case "$prev" in
        --logdir)
            _filedir -d
            return
            ;;
        --ssh-socket|-i|--serverfifo|--jserverfifo|--terminal-path|-S|--ctl-socket)
            _filedir
            return
            ;;
        --ssh-config|-F)
            _filedir
            COMPREPLY+=($(compgen -W "none" -- "$cur"))
            return
            ;;
        --jumphost|-j|-J)
            _known_hosts_real -- "$cur"
            return
            ;;
        --port|-p|--jport|--tunnel|--reversetunnel|--reverse-tunnel|-L|-R|-r|--dynamic|-D|--stdio-forward|-W|--keepalive|-k|-e|--disconnect-timeout|--verbose|-c|--ssh-option|-o|--name)
            return
            ;;
        --username|-u|-l)
            COMPREPLY=($(compgen -u -- "$cur"))
            return
            ;;
        --command)
            COMPREPLY=($(compgen -c -- "$cur"))
            return
            ;;
        --attach|--kill)
            COMPREPLY=($(compgen -W "$(_et_saved_sessions)" -- "$cur"))
            return
            ;;
        -O)
            COMPREPLY=($(compgen -W "check forward cancel exit stop" -- "$cur"))
            return
            ;;
        --flow-control)
            COMPREPLY=($(compgen -W "none backpressure discard" -- "$cur"))
            return
            ;;
        --remote-shell)
            COMPREPLY=($(compgen -W "posix cmd powershell" -- "$cur"))
            return
            ;;
    esac

    if [[ "$cur" == -* ]]; then
        COMPREPLY=($(compgen -W "
            --help --version --verbose --command --forward-ssh-agent
            --jumphost --jport --kill-other-sessions --logtostdout
            --no-terminal --no-pty --tunnel --reversetunnel --dynamic
            --stdio-forward --port --silent --serverfifo --ssh-socket
            --username --noexit --jserverfifo --macserver --winserver
            --remote-shell --keepalive --logdir --telemetry --terminal-path
            --ssh-option --ssh-config --no-ssh-config --flow-control
            --disconnect-timeout --close-on-hangup --ctl --ctl-socket
            --name --attach --kill --list --no-persist
            -N -T -t -D -W -L -R -r -M -S -O -F -G -V -X -Y -x
            -c -f -h -p -u -v -e -k -l -o -i -j -J
        " -- "$cur"))
        return
    fi

    _known_hosts_real -- "$cur"
}

_etctl() {
    local cur prev words cword
    _init_completion || return

    local verbs="open kill run read expect write writeln key wait resize sniff observe attach sessions info gc help"

    if (( cword == 1 )); then
        if [[ "$cur" == -* ]]; then
            COMPREPLY=($(compgen -W "-h --help -v --version" -- "$cur"))
        else
            COMPREPLY=($(compgen -W "$verbs" -- "$cur"))
        fi
        return
    fi

    local cmd="${words[1]}"

    case "$prev" in
        --framing)
            COMPREPLY=($(compgen -W "auto osc133 mark" -- "$cur"))
            return
            ;;
        --cursor|--timeout)
            return
            ;;
        --idle)
            if [[ "$cmd" == "wait" ]]; then
                return
            fi
            ;;
    esac

    case "$cmd" in
        help)
            if (( cword == 2 )); then
                COMPREPLY=($(compgen -W "$verbs" -- "$cur"))
            fi
            return
            ;;
        sessions)
            if [[ "$cur" == -* ]]; then
                COMPREPLY=($(compgen -W "-h --help" -- "$cur"))
            fi
            return
            ;;
        gc)
            if [[ "$cur" == -* ]]; then
                COMPREPLY=($(compgen -W "--idle --force -h --help" -- "$cur"))
            fi
            return
            ;;
        open)
            if (( cword == 2 )); then
                COMPREPLY=($(compgen -W "$(_et_control_sessions)" -- "$cur"))
                return
            elif (( cword == 3 )) && [[ "$cur" != -* ]]; then
                _known_hosts_real -- "$cur"
                return
            fi
            _et
            return
            ;;
    esac

    if [[ "$cur" == -* ]]; then
        case "$cmd" in
            kill)
                COMPREPLY=($(compgen -W "--wait --wait= -h --help" -- "$cur"))
                ;;
            read)
                COMPREPLY=($(compgen -W "--cursor --strip --follow --timeout -h --help" -- "$cur"))
                ;;
            sniff)
                COMPREPLY=($(compgen -W "--cursor --tail --follow -h --help" -- "$cur"))
                ;;
            wait)
                COMPREPLY=($(compgen -W "--idle --timeout -h --help" -- "$cur"))
                ;;
            writeln)
                COMPREPLY=($(compgen -W "--secret -h --help" -- "$cur"))
                ;;
            run)
                COMPREPLY=($(compgen -W "--timeout --framing -h --help" -- "$cur"))
                ;;
            expect)
                COMPREPLY=($(compgen -W "--timeout --from-start --exact --cursor -h --help" -- "$cur"))
                ;;
            attach|observe)
                COMPREPLY=($(compgen -W "--cursor --tail --no-resize -h --help" -- "$cur"))
                ;;
            info|write|key|resize)
                COMPREPLY=($(compgen -W "-h --help" -- "$cur"))
                ;;
        esac
        return
    fi

    # Count non-flag positional words before `cword` so flags like
    # `etctl read --strip <TAB>` and `etctl kill --wait=5 <TAB>` still complete
    # the session name (including when bash splits `--opt=val` on `=`).
    local pos=0 idx=2 word
    while (( idx < cword )); do
        word="${words[idx]}"
        case "$word" in
            --*=*)
                (( idx += 1 ))
                continue
                ;;
            --cursor|--timeout|--framing)
                if (( idx + 1 < cword )) && [[ "${words[idx + 1]}" == "=" ]]; then
                    (( idx += 3 ))
                else
                    (( idx += 2 ))
                fi
                continue
                ;;
            --idle)
                if (( idx + 1 < cword )) && [[ "${words[idx + 1]}" == "=" ]]; then
                    (( idx += 3 ))
                elif [[ "$cmd" == "wait" ]]; then
                    (( idx += 2 ))
                else
                    (( idx += 1 ))
                fi
                continue
                ;;
            -*)
                if (( idx + 1 < cword )) && [[ "${words[idx + 1]}" == "=" ]]; then
                    (( idx += 3 ))
                else
                    (( idx += 1 ))
                fi
                continue
                ;;
        esac
        (( pos += 1 ))
        (( idx += 1 ))
    done

    if (( pos == 0 )); then
        COMPREPLY=($(compgen -W "$(_et_control_sessions)" -- "$cur"))
        return
    fi

    if [[ "$cmd" == "key" ]]; then
        COMPREPLY=($(compgen -W "
            enter return tab esc escape space bs backspace del delete ins insert
            up down left right home end pgup pageup pgdn pagedown
            f1 f2 f3 f4 f5 f6 f7 f8 f9 f10 f11 f12
            interrupt int intr eof ^c ^d ^z
        " -- "$cur"))
    fi
}

complete -F _et et et1
complete -F _etctl etctl
