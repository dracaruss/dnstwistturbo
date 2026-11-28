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
python3 dnstwistturbo.py acme.com --org "Acme Corp"
```

If the client has given you a list of the domains they own, pass it with `--known`. Those domains are marked as confirmed, and the tool tells you when its own guess disagreed with the list.

```
python3 dnstwistturbo.py acme.com --org "Acme Corp" --known acme_domains.txt -o out/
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

## Output

Each lookalike gets a verdict of CLIENT-OWNED in green, UNKNOWN in yellow, or LIKELY MALICIOUS in red, along with a confidence level and the evidence behind it. Every run also writes four files to the output folder. The file ending in `_threats.txt` holds the unknown and malicious domains, `_malicious.txt` holds only the malicious ones, `_client.txt` holds the client owned ones, and `_turbo.json` holds the full results.

## Test

The test script checks the scoring logic offline with mocked network results, so it runs without internet access.

```
python3 test_turbo.py
```
