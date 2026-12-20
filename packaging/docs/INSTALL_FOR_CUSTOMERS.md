# Cyber Chowki: install guide

## 1. What you need
- Two Kali Linux VMs on the same host-only network: the **Console VM** (at least 2 GB RAM) and one plain Kali VM as a **user PC**.
- `cyberchowki_1.0_amd64.deb` on the Console VM.

## 2. Install on the Console VM
    sudo apt install ./cyberchowki_1.0_amd64.deb

## 3. Start it
From the menu ("Cyber Chowki Admin Console") or:

    cyberchowki-console

## 4. First-run registration
Fill in the registration. The Console shows **8 recovery codes**: write them on paper and keep them offline.

## 5. The e-mail codes
Option A, lab mode (codes are printed in the terminal, no Gmail needed):

    cyberchowki-console --dev

Option B, real e-mail (your own Gmail app password, typed only into the hidden prompt):

    cyberchowki-set-sender

## 6. Connect a PC
1. In the Console open **Users & Groups** and add the user PC (private IP).
2. The Console shows ONE short command. Type it on the user-PC VM.
3. Wait until the PC shows Online.

## 7. Demo in 10 steps
1. Sign in to the Console.
2. Open **Overview** and look at the network map.
3. Scan the lab network on the **Scan** page.
4. Look at the open **ports** of the PC and its risk points.
5. On **Permissions** fix one risky setting, then press Undo.
6. On **Malware** make the EICAR test file on the user PC (a harmless test string, not a virus) and see the alert.
7. **Isolate** the PC from the Console.
8. **Release** it again.
9. Open the **Audit log** and see every step with its hash chain.
10. Open **Reports** and export the session report as PDF.

## 8. Uninstall and start fresh

    sudo apt remove cyberchowki

Your data stays. To start completely fresh delete the two data folders (this cannot be undone):

    rm -rf ~/.local/share/cyberchowki
    rm -rf ~/.config/cyberchowki

## 9. Troubleshooting
- **Agent offline:** check that the user PC can reach the Console on port 8443 (`curl -k https://<console-ip>:8443`), and that both VMs are on the same host-only network.
- **No mail code:** run `cyberchowki-set-sender` and use the "Send test email" button in Settings, or start with `cyberchowki-console --dev`. Check the spam folder.
- **Window does not open:** run `cyberchowki-console` in a terminal and read the message. `libxcb-cursor0` and `qt6-qpa-plugins` must be installed (the package depends on them).
