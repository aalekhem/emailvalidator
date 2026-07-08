"""
email_validator.py

Validates leads (e.g. exported from Apollo CRM) before sending outreach emails.

Checks performed, in order (cheapest first):
  1. Syntax check      - regex, catches malformed addresses instantly
  2. MX record check   - does the domain actually accept mail?
  3. SMTP handshake    - does the specific mailbox exist? (RCPT TO, no email sent)

Usage:
    python3 email_validator.py someone@example.com                    # single email
    python3 email_validator.py a@example.com b@example.com c@x.com     # multiple emails at once
    python3 email_validator.py leads.csv                               # batch CSV (auto-detects email column)
    python3 email_validator.py leads.csv --email-column Email --output out.csv --delay 2
    python3 email_validator.py leads.csv --mx-only           # syntax + MX only, no SMTP (use if port 25 is blocked)

Notes / limitations (read before trusting the output blindly):
  - Big providers (Gmail, Outlook/Office365, Yahoo) often refuse to answer RCPT TO
    honestly to stop exactly this kind of probing. These will usually come back
    as "unknown" rather than a clean valid/invalid.
  - Catch-all domains accept RCPT TO for almost any address at that domain, even
    fake ones. The script flags these as "catch_all" so you know to trust them less.
  - Don't run this at high concurrency against the same domain - some mail servers
    will start greylisting or blocking your IP. There's a small delay built in.
  - This confirms deliverability, not whether the person still works there or
    reads the inbox.
"""

import argparse
import csv
import os
import re
import smtplib
import socket
import sys
import time

try:
    import dns.resolver
except ImportError:
    sys.exit("Missing dependency. Run: pip install dnspython --break-system-packages")

EMAIL_REGEX = re.compile(
    r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$"
)

# The address the SMTP server thinks is sending the probe. Use a real domain
# you control (ideally the one you'll actually send outreach from).
FROM_ADDRESS = "verify@yourdomain.com"

# A clearly-fake address used to test whether a domain is "catch-all"
# (i.e. it accepts RCPT TO for literally anything).
CATCH_ALL_PROBE_PREFIX = "definitely-not-a-real-user-9f8e7d6c"


def check_syntax(email: str) -> bool:
    return bool(EMAIL_REGEX.match(email))


def get_mx_records(domain: str):
    try:
        answers = dns.resolver.resolve(domain, "MX", lifetime=10)
        # Sort by preference (lower = higher priority)
        records = sorted(answers, key=lambda r: r.preference)
        return [str(r.exchange).rstrip(".") for r in records]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.Timeout):
        return []
    except Exception:
        return []


def smtp_probe(mx_host: str, from_address: str, to_address: str, timeout: int = 10):
    """
    Returns (code, message) from the RCPT TO command, or (None, error_string)
    if the connection/handshake itself failed.
    """
    try:
        server = smtplib.SMTP(timeout=timeout)
        server.set_debuglevel(0)
        server.connect(mx_host, 25)
        server.helo(server.local_hostname or "verifier.local")
        server.mail(from_address)
        code, message = server.rcpt(to_address)
        server.quit()
        return code, message.decode(errors="ignore") if isinstance(message, bytes) else message
    except (socket.timeout, ConnectionRefusedError, smtplib.SMTPServerDisconnected) as e:
        return None, f"connection_failed: {e}"
    except smtplib.SMTPException as e:
        return None, f"smtp_error: {e}"
    except Exception as e:
        return None, f"error: {e}"


def validate_email(email: str, from_address: str = FROM_ADDRESS, mx_only: bool = False) -> dict:
    result = {
        "email": email,
        "syntax_ok": False,
        "mx_found": False,
        "mx_host": None,
        "smtp_code": None,
        "smtp_message": None,
        "catch_all": False,
        "status": "invalid",  # invalid | valid | catch_all | unknown | valid_mx_only
    }

    if not check_syntax(email):
        result["status"] = "invalid"
        return result
    result["syntax_ok"] = True

    domain = email.split("@", 1)[1]
    mx_hosts = get_mx_records(domain)
    if not mx_hosts:
        result["status"] = "invalid"  # domain can't receive mail at all
        return result
    result["mx_found"] = True
    mx_host = mx_hosts[0]
    result["mx_host"] = mx_host

    if mx_only:
        # No SMTP probe - syntax + MX passing is as far as we go.
        result["status"] = "valid_mx_only"
        return result

    # Step 1: probe the real address
    code, message = smtp_probe(mx_host, from_address, email)
    result["smtp_code"] = code
    result["smtp_message"] = message

    if code is None:
        # Couldn't even talk to the server, or it blocked us -> can't confirm
        result["status"] = "unknown"
        return result

    if code >= 500:
        result["status"] = "invalid"
        return result

    if 200 <= code < 300:
        # Server accepted it - but check if it's a catch-all before trusting that
        time.sleep(1)
        fake_email = f"{CATCH_ALL_PROBE_PREFIX}@{domain}"
        fake_code, _ = smtp_probe(mx_host, from_address, fake_email)
        if fake_code is not None and 200 <= fake_code < 300:
            result["catch_all"] = True
            result["status"] = "catch_all"
        else:
            result["status"] = "valid"
        return result

    # 4xx = greylisting / temporary rejection, common with Gmail/Outlook probing defenses
    result["status"] = "unknown"
    return result


def check_port25(host: str, timeout: int = 8):
    """Quick diagnostic: can we even open a TCP connection to this host on port 25?"""
    try:
        with socket.create_connection((host, 25), timeout=timeout) as s:
            banner = s.recv(256)
            print(f"✅ Connected to {host}:25 successfully.")
            print(f"   Server banner: {banner.decode(errors='ignore').strip()}")
            print("   Port 25 is OPEN on this network - the full SMTP mailbox check will work here.")
    except (socket.timeout, TimeoutError):
        print(f"❌ Connection to {host}:25 timed out.")
        print("   Port 25 is likely BLOCKED on this network (common on ISPs/home routers/cloud VMs).")
        print("   Try running this script from a different network (e.g. a VPS or EC2 instance)")
        print("   and re-run this same --check-port25 test there first.")
    except ConnectionRefusedError:
        print(f"❌ Connection to {host}:25 was refused.")
        print("   Either the mail server itself rejected it, or something in between actively blocked it.")
    except Exception as e:
        print(f"❌ Could not connect to {host}:25 - {e}")


def guess_email_column(fieldnames):
    if not fieldnames:
        return None
    candidates = ["email", "email_address", "e-mail", "emailaddress", "contact_email"]
    for name in fieldnames:
        if name.strip().lower() in candidates:
            return name
    # fallback: any column whose name contains "email"
    for name in fieldnames:
        if "email" in name.strip().lower():
            return name
    return None


def run_csv(input_path: str, email_column: str, output_path: str, delay: float = 1.5, mx_only: bool = False):
    with open(input_path, newline="", encoding="utf-8") as f_in:
        reader = csv.DictReader(f_in)
        rows = list(reader)
        original_fieldnames = reader.fieldnames

        if email_column is None:
            email_column = guess_email_column(original_fieldnames)
            if email_column is None:
                sys.exit(
                    f"Couldn't auto-detect an email column in {original_fieldnames}. "
                    f"Specify it with --email-column <name>."
                )
            print(f"Auto-detected email column: '{email_column}'")

        fieldnames = original_fieldnames + [
            "email_status", "syntax_ok", "mx_found", "mx_host",
            "smtp_code", "smtp_message", "catch_all",
        ]

    connection_failures = 0
    checked = 0

    with open(output_path, "w", newline="", encoding="utf-8") as f_out:
        writer = csv.DictWriter(f_out, fieldnames=fieldnames)
        writer.writeheader()

        for i, row in enumerate(rows, 1):
            email = (row.get(email_column) or "").strip()
            if not email:
                row.update({"email_status": "missing", "syntax_ok": False, "mx_found": False,
                            "mx_host": None, "smtp_code": None, "smtp_message": None, "catch_all": False})
                writer.writerow(row)
                continue

            r = validate_email(email, mx_only=mx_only)
            row.update({
                "email_status": r["status"],
                "syntax_ok": r["syntax_ok"],
                "mx_found": r["mx_found"],
                "mx_host": r["mx_host"],
                "smtp_code": r["smtp_code"],
                "smtp_message": r["smtp_message"],
                "catch_all": r["catch_all"],
            })
            writer.writerow(row)
            print(f"[{i}/{len(rows)}] {email} -> {r['status']}")

            if not mx_only:
                checked += 1
                if r["smtp_message"] and "connection_failed" in str(r["smtp_message"]):
                    connection_failures += 1

            time.sleep(delay)  # be polite, avoid getting rate-limited/blacklisted

    print(f"\nDone. Results written to {output_path}")

    if not mx_only and checked >= 3 and connection_failures == checked:
        print(
            "\nHeads up: every single SMTP probe failed with a connection error.\n"
            "This almost always means outbound port 25 is blocked on your network\n"
            "(very common on ISPs and cloud VMs), not that these emails are bad.\n"
            "Try re-running with --mx-only to fall back to syntax + MX validation:\n"
            f"    python3 email_validator.py {input_path} --mx-only"
        )


def main():
    parser = argparse.ArgumentParser(description="Validate lead emails before outreach.")
    parser.add_argument("targets", nargs="+",
                         help="One or more email addresses, and/or a path to a .csv file of leads")
    parser.add_argument("--email-column", default=None, help="CSV only: column name containing emails (auto-detected if omitted)")
    parser.add_argument("--output", default=None, help="CSV only: output file path (default: <input>_validated.csv)")
    parser.add_argument("--delay", type=float, default=1.5, help="CSV only: seconds between SMTP checks")
    parser.add_argument("--mx-only", action="store_true",
                         help="Skip the SMTP mailbox check entirely (syntax + MX record only). "
                              "Use this if port 25 is blocked on your network and every result comes back 'unknown'.")
    parser.add_argument("--check-port25", action="store_true",
                         help="Diagnostic mode: test whether port 25 is reachable to the given host/domain, then exit. "
                              "Example: python3 email_validator.py mx.zoho.com --check-port25")

    args = parser.parse_args()

    if args.check_port25:
        for target in args.targets:
            print(f"Testing {target} ...")
            check_port25(target)
            print()
        return

    for target in args.targets:
        is_csv = target.lower().endswith(".csv")

        if is_csv:
            if not os.path.isfile(target):
                print(f"File not found: {target}")
                continue
            output_path = args.output or target.rsplit(".", 1)[0] + "_validated.csv"
            run_csv(target, args.email_column, output_path, args.delay, mx_only=args.mx_only)
        else:
            result = validate_email(target, mx_only=args.mx_only)
            print(f"--- {target} ---")
            for k, v in result.items():
                print(f"{k:15s}: {v}")
            print()


if __name__ == "__main__":
    main()