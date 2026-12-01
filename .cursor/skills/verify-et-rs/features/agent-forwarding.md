# ssh-agent forwarding

`--forward-ssh-agent` exposes the client's `SSH_AUTH_SOCK` inside the remote session.

## Sub-features

- Remote `SSH_AUTH_SOCK` is a socket 0600 owned by the user, in a 0700 directory.
- `ssh-add -l` on the server lists the client's keys.

## How to get to it (user POV)

`et --forward-ssh-agent host`, then `ssh-add -l` or `git pull` over ssh on the server.

## Driving it with qa-live

`scripts/qa-live.sh run S5`. The script starts its own `ssh-agent`, adds the
generated test key, runs `stat` and `ssh-add -l` through `-T --command`, and
compares the fingerprint.

## Gotchas

- The script kills only the ssh-agent it started (`SSH_AGENT_PID`); the user's agent is untouched.
- The agent proxy socket lives in an `et-agent-<id>` directory under the temp dir. `/tmp/et-ssh-<uid>` is a different thing: the OpenSSH ControlMaster socket directory used for the bootstrap, shared per user, so parallel tests need their own TMPDIR.
