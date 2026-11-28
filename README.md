# dnstwistturbo

dnstwistturbo wraps dnstwist for external penetration testing recon. It finds registered lookalikes of a client domain and decides, for each one, whether the client owns it as a defensive registration or whether it belongs to someone else and is a possible typosquatting or phishing threat.

Ownership is always inferred, never proven. Confirm every verdict against the client's own list of registered domains before it goes in a report.

## Install

Python 3.9 or newer is required. On Kali, use a virtual environment so pip does not clash with system packages.

```
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

If you would rather not use a virtual environment, run `pip install -r requirements.txt --break-system-packages` instead. A copy of dnstwist.py sitting in the same folder as the script also works.

## Use

Run it against the client's real domain, and give it the client's legal or brand name so it can match registration and network records.

```
python3 dnstwistturbo.py acme.com -c "Acme Corp"
```

The `-c` and `-d` flags work the same way they do in scopecheck. Use `-c` for each client name as it may appear in WHOIS or RDAP, and `-d` for any other domains the client owns. Both accept comma separated values and can be repeated.

If the client has given you a list of the domains they own, pass it with `--known`. Those domains are marked as confirmed, and the tool tells you when its own guess disagreed with the list.

```
python3 dnstwistturbo.py acme.com -c "Acme Corp" --known acme_domains.txt -o out/
```

To print only the unknown and likely malicious domains, one per line, so they can be piped into another tool, use `--list`.

```
python3 dnstwistturbo.py acme.com --list > lookalikes.txt
```

If you already have dnstwist JSON output, you can feed it in and skip the dnstwist run.

```
dnstwist -r -a -m -f json acme.com > dt.json
python3 dnstwistturbo.py acme.com --from-json dt.json
```

Run `python3 dnstwistturbo.py -h` to see every option, including switches that skip the HTTP, TLS, WHOIS or mail checks.

## Working with scopecheck

scopecheck runs first in the methodology, so dnstwistturbo builds on it and never the other way round. The easiest layout is to clone both repos side by side in one engagement folder, so that dnstwistturbo and IP-Scope-Checker sit next to each other. dnstwistturbo looks one folder up and finds scopecheck.py on its own, with no copying. It also finds scopecheck.py if it sits in the same folder or the folder you run from. Once found, dnstwistturbo uses its ownership lookup, its provider list and its client name matching, so the two tools agree on who owns an IP. If scopecheck.py lives somewhere else, point to it with `--scopecheck-py` or the `SCOPECHECK_PY` environment variable. If it cannot be found, dnstwistturbo falls back to its own built in lookup, and the baseline line at the top of the output tells you which one was used.

To reuse a finished scopecheck run, pass its output folder with `--scopecheck`. dnstwistturbo then treats the IPs scopecheck marked testable or testable with caveats as client IPs, adds any netblocks registered to the client, and adds the client domains from mail_domains.txt. A lookalike that resolves to one of the client's testable IPs is then scored as strongly client owned.

```
python3 scopecheck.py -i scope.txt -c "Acme Corp" -d acme.com -o sc_acme
python3 dnstwistturbo.py acme.com -c "Acme Corp" --scopecheck sc_acme -o turbo_acme
```

The client owned lookalikes in the `_client.txt` file can go back into scopecheck as new scope candidates once the client confirms them.

## Output

Each lookalike gets a verdict of CLIENT-OWNED in green, UNKNOWN in yellow, or LIKELY MALICIOUS in red, along with a confidence level and the evidence behind it. Every run also writes four files to the output folder. The file ending in `_threats.txt` holds the unknown and malicious domains, `_malicious.txt` holds only the malicious ones, `_client.txt` holds the client owned ones, and `_turbo.json` holds the full results.

## Test

The test script checks the scoring logic offline with mocked network results, so it runs without internet access. It also tests the scopecheck integration when it can find a copy of scopecheck.py, which you can point it at with the `SC_FILE` environment variable.

```
python3 test_turbo.py
```
