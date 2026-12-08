# Armadillo Zero — observer demo

## What it does

An intruder gets a clinic staff member's password and logs into the clinic's
Linux server over SSH. `auth.log` would only show *that* someone logged in.
Armadillo Zero records *what they did*: everything that appeared on their
terminal. Passwords typed at hidden prompts (`sudo`, `passwd`) are never
recorded. The recording is stored where the logged-in account can't read,
change or delete it. Afterwards the admin replays the session like a video.

## What is real today, and what is not

| Works and verified (VM checklist, 20/20) | Not built yet |
|---|---|
| Every SSH session of an observed user is recorded | Encryption of recordings |
| Hidden-prompt passwords never recorded | Upload to IPFS |
| The user can't see, edit or delete the recording | Anchoring on Polkadot |
| Tricks to escape it are blocked or recorded anyway | Web dashboard and AI summary |
| No recorder → SSH login refused (fail closed) | `simulate_breach.sh` |
| Session cut short → marked `abnormal_end` | |

**Say this in the demo:** recordings currently live only on the server
itself. An attacker who becomes **root** can stop the recorder or delete
`/var/lib/armadillo`. Sealing recordings off the machine (encrypt → IPFS →
Polkadot) is the next step, and it is what will make "prove it even after the
logs are wiped" true. Don't claim that part yet.

## Setup (once)

Use the VM from `deploy/VM-CHECKLIST.md` (Fedora 45 Cloud, `clinic` observed,
password `s3cret-canary`). Then, on the host, in fish:

```fish
# Avoid typing your key passphrase on camera:
eval (ssh-agent -c); ssh-add

# Fetch the newest recording from the VM and turn it into a .cast:
function az-last
    ssh -p 2222 az@localhost 'sudo sh -c "cat \$(ls -t /var/lib/armadillo/sessions/*.ndjson | head -1)"' > /tmp/az-last.ndjson
    python3 ~/Projects/Apps/Armadillo-Zero/scripts/spool2cast.py /tmp/az-last.ndjson > /tmp/az-last.cast
end
```

Boot the VM (`qemu-kvm ...` from the checklist) and wait for `az-vm login:`.
Put two terminals side by side: **left = intruder**, **right = admin**.

## Demo script (about 2½ minutes)

### 1. The problem (15 s, talk over a title)
"A small clinic runs a Linux server with no security team. An intruder steals
a staff password, logs in, and deletes the logs. Today the clinic is left with
nothing. Armadillo Zero records what the intruder actually did."

### 2. The recorder is on (15 s, right terminal)
```fish
ssh -p 2222 az@localhost 'systemctl is-active armadillo-agent; getent passwd clinic | cut -d: -f7'
```
Say: "The agent runs as its own user. Clinic's login shell is the observer."

### 3. The intruder (45 s, left terminal)
```fish
ssh -p 2222 clinic@localhost          # password: s3cret-canary
```
Then type:
```bash
whoami; id
sudo -k; sudo cat /etc/shadow | head -3     # type s3cret-canary at the hidden prompt
history -c; rm -f ~/.bash_history           # "covering tracks"
echo x > "$SSH_TTY"                          # tries to write past the recorder → Device or resource busy
chsh -s /bin/bash                            # tries to escape future recording → Authentication failure
exit
```
Say: "They try to hide: clear history, write straight to the terminal, change
their shell. All of it fails or gets recorded."

### 4. The investigation (45 s, right terminal)
```fish
az-last
asciinema play -s 2 /tmp/az-last.cast
```
The replay shows the whole session at double speed, including the
track-covering. Then prove the password wasn't recorded:
```fish
asciinema convert /tmp/az-last.cast - -f txt | grep -c s3cret-canary   # 0
grep -c s3cret-canary /tmp/az-last.ndjson                             # 0
```
Say: "The admin sees exactly what happened. The password typed at sudo's
hidden prompt is not in the recording."

### 5. Failure handling (20 s)
Right: `ssh -p 2222 az@localhost sudo systemctl stop armadillo-agent`
Left: `ssh -p 2222 clinic@localhost` → `Armadillo Zero recorder unavailable; login refused`
Right: `ssh -p 2222 az@localhost sudo systemctl start armadillo-agent`
Say: "If the recorder is down, remote logins are refused rather than allowed
unrecorded. The local console still works, so the admin is never locked out."

### 6. Honest limitation (15 s)
Read the "Say this in the demo" paragraph above.

## Recording it

- **Video:** record the screen with `wf-recorder` (sway) or OBS. asciinema
  records only one terminal, but this demo has two side by side.
- **A shareable replay of the intruder session:** `/tmp/az-last.cast` is a
  normal asciinema file. `asciinema upload /tmp/az-last.cast` makes it
  **public** on asciinema.org. That's fine because all demo data is synthetic,
  but check it first.
- **Your own terminal as a cast:** `asciinema rec scene3.cast`, run the scene,
  then `exit`. Join scenes with `asciinema cat a.cast b.cast > all.cast`.

Avoid `top` in the demo: it shows a blank screen through the observer (known
issue). `vim`, `cat`, `ls`, `sudo` and `rm` all work.
