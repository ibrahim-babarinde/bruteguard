# BruteGuard

Detects SSH brute force activity in Linux auth logs and sends Telegram alerts. Python 3.8+ (3.11+ recommended), no dependencies.

## Detections

| Rule | Severity | MITRE ATT&CK |
|---|---|---|
| 5 or more failures from one IP in 5 minutes | High | T1110.001 |
| 4 or more usernames from one IP in 5 minutes | High | T1110.003 |
| 5 or more source IPs targeting one username in 5 minutes | High | T1110 |
| Successful login after a brute force | Critical | T1110, T1078 |

## Run

    python3 detector.py samples/auth.log
    python3 -m unittest discover -s tests -t .
    sudo python3 detector.py /var/log/auth.log --follow

On systems that only use journald, install rsyslog to get /var/log/auth.log.

## Telegram alerts

1. Create a bot with @BotFather and copy the token.
2. Send your bot a message, then open `https://api.telegram.org/bot<TOKEN>/getUpdates` to find your chat ID.
3. Run:

        export TELEGRAM_BOT_TOKEN=...
        export TELEGRAM_CHAT_ID=...
        python3 detector.py /var/log/auth.log --follow --telegram

With sudo, use `sudo --preserve-env=TELEGRAM_BOT_TOKEN,TELEGRAM_CHAT_ID`.

## Attack it (your own VM only)

    hydra -l testuser -P wordlist.txt -t 1 ssh://<VM_IP>

Put the correct password at the end of the wordlist to trigger the critical alert. Use `-t 1` (one attempt at a time); with several parallel threads, the correct password can succeed before enough failures have been logged.

## Live demo

Detector watching `journalctl` on a Kali VM while Hydra brute forces the local SSH service:

![BruteGuard catching a live Hydra attack, with both a HIGH brute_force alert and a CRITICAL success_after_bruteforce alert](screenshots/hydra-detection.png)

## Known gaps

- Slow attacks below the threshold are missed.
- OpenSSH "message repeated" lines and PAM-only failures are not counted.
