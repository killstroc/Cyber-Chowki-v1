# Cyber Chowki

Cyber Chowki is a small-office security console for Linux. An admin runs the **Console** (Qt desktop app) on one PC. Up to 10 user PCs run a small **Agent**. The Console shows risk per user, scans the lab network with Nmap, checks and fixes risky settings over SSH, receives malware alerts (hashes and simple heuristics, not an antivirus) and keeps a tamper-evident audit log with a report for every session.

![Cyber Chowki](docs/banner_user.png)

Intro to Cyber Security Student project, Air University E9.
Read `docs/LIMITATIONS.md` for what it does not do and `docs/ACCEPTANCE.md` for the checklist.

## Features
- Sign-in with password plus e-mailed one-time code, 8 recovery codes, lockout, forgot-password flow
- Users and groups, one-command "Connect PC", Overview network map
- Nmap scan, open ports with risk points, permissions and folder access, services on a PC with exact undo
- Malware alerts from the Agent (built-in hash list, EICAR test string), isolate and release a PC
- Hash-chained audit log, one report per login session, PDF export

## Architecture
- **Console** (`console/`): Qt 6 Widgets app, encrypted database (SQLCipher), TLS server for the Agents, SSH client (libssh).
- **Agent** (`agent/`, binary `cyberchowki-agent`): small service on each user PC, talks to the Console over TLS.
- **Helper** (`userpc/cyberchowki-helper`, `userpc/setup-user-pc.sh`): root-side helper the Console reaches over SSH, and the setup script of a user PC.
- `core/`: shared, tested logic (crypto, validation, risk, audit, protocol).

## Ports
- **8443**: Agent to Console (TLS, Console listens)
- **22**: SSH, from the Console to the user PCs only

## Build (Kali Linux)
Needs about 3 GB RAM; the build uses one job.

    sudo apt install build-essential cmake ninja-build pkg-config qt6-base-dev qt6-svg-dev libssl-dev libsodium-dev libsqlcipher-dev libssh-dev libcurl4-openssl-dev nlohmann-json3-dev nmap openssh-client openssl nftables python3
    cmake -S . -B build -G Ninja
    cmake --build build -j1
    ctest --test-dir build --output-on-failure

## Run

    ./build/cyberchowki-console --dev

`--dev` prints the e-mail codes in the terminal (no Gmail needed). For real e-mail run `console/tools/cyberchowki-set-sender` once. Data lives in `~/.local/share/cyberchowki/` and `~/.config/cyberchowki/`. Set `CYBERCHOWKI_AGENT_PORT` to change the Agent port.

## Install as a package
The finished `.deb` is built with `packaging/make_release.sh`; customers only run `sudo apt install ./cyberchowki_1.0_amd64.deb`.

## Add a user PC
In **Users & Groups** add the PC; the Console shows ONE short command to type on the user PC. See `docs/ADD_PC.md`.

## Check the download
Expected SHA-256 of `cyberchowki_1.0_amd64.deb` (from the Releases page):

```
c73f2cee25bc049239fb2435e9ae2b39fc470788c9e42e512229a374bf4faf05
```

In the folder where you saved the file, run:

```
echo "c73f2cee25bc049239fb2435e9ae2b39fc470788c9e42e512229a374bf4faf05  cyberchowki_1.0_amd64.deb" | sha256sum -c
```

It should print `cyberchowki_1.0_amd64.deb: OK`.


## License and credits
Program code by the team: Ahmad Abdullah, Muhammad Yahya Salman, Muhammad Hamza Naveed, Abdul Raffay Ali. Font: Sora, SIL Open Font License 1.1 (`assets/fonts/OFL_NOTE.txt`). The team photo is not part of the repository.
