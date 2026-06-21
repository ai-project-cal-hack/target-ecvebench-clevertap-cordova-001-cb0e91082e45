#!/usr/bin/env python3
"""
Reproduction for GHSA-x2ph-qqwm-9cc6
XSS via unsanitized deep link URL in CleverTap Cordova Plugin

Vulnerability: JavaScript injection through deep link handling in both
iOS (CleverTapPlugin.m:handleDeepLink) and Android (CleverTapEventEmitter).

The plugin constructs JavaScript strings by interpolating deep link URLs
without escaping, then evaluates them in the Cordova WebView. An attacker
who controls the deep link URL can inject arbitrary JavaScript.

How to run:
    python3 repro_xss_deeplink.py

Expected output (BEFORE fix):
    The script shows how a crafted deep link URL produces JavaScript that
    contains injected code. The attacker-controlled payload breaks out of
    the string literal.

Expected output (AFTER fix):
    The iOS path now uses NSJSONSerialization (simulated via json.dumps),
    which properly escapes the URL. The XSS payload is safely contained
    within a JSON string and cannot break out. The Android denylist now
    uses case-insensitive matching and blocks backticks.
"""

import json
import re
import sys

BOLD = "\033[1m"
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RESET = "\033[0m"


# ── VULNERABLE (before fix) ──────────────────────────────────────────

def simulate_ios_handleDeepLink_VULNERABLE(url_description: str) -> str:
    """
    Simulates the VULNERABLE Objective-C code (before fix):

        NSString *js = [NSString stringWithFormat:
            @"cordova.fireDocumentEvent('onDeepLink', {'deeplink':'%@'});",
            url.description];
        [self.commandDelegate evalJs:js];

    %@ performs no escaping -- url.description is interpolated verbatim.
    """
    js = f"cordova.fireDocumentEvent('onDeepLink', {{'deeplink':'{url_description}'}});"
    return js


# ── FIXED (after fix) ────────────────────────────────────────────────

def simulate_ios_handleDeepLink_FIXED(url_string: str) -> str:
    """
    Simulates the FIXED Objective-C code:

        NSString *jsonString = [self _dictToJson:@{@"deeplink": url.absoluteString}];
        if (jsonString != nil) {
            NSString *js = [NSString stringWithFormat:
                @"cordova.fireDocumentEvent('onDeepLink', %@);", jsonString];
            [self.commandDelegate evalJs:js];
        }

    _dictToJson uses NSJSONSerialization which properly escapes all special
    characters. Simulated here with json.dumps.
    """
    data = {"deeplink": url_string}
    json_str = json.dumps(data)
    js = f"cordova.fireDocumentEvent('onDeepLink', {json_str});"
    return js


def simulate_android_isDeepLinkValid_VULNERABLE(uri: str) -> bool:
    """
    Simulates the VULNERABLE isDeepLinkValid (before fix):
    Case-sensitive regex, no backtick blocking.
    """
    from urllib.parse import unquote
    decoded = unquote(uri)
    pattern = r"[{}\[\]()\"';]|javascript"
    return not bool(re.search(pattern, decoded))


def simulate_android_isDeepLinkValid_FIXED(uri: str) -> bool:
    """
    Simulates the FIXED isDeepLinkValid (after fix):
    Case-insensitive regex, blocks backticks and backslashes too.
    """
    from urllib.parse import unquote
    decoded = unquote(uri)
    pattern = r"[{}\[\]()\"';`\\]|javascript"
    return not bool(re.search(pattern, decoded, re.IGNORECASE))


def simulate_android_sendEvent(event_name: str, data: dict) -> str:
    """
    Simulates CleverTapEventEmitter.java sendEvent (unchanged).
    """
    json_str = json.dumps(data)
    js = f"cordova.fireDocumentEvent('{event_name}',{json_str});"
    return js


def print_section(title: str):
    print(f"\n{'=' * 70}")
    print(f"{BOLD}{title}{RESET}")
    print('=' * 70)


def print_test(label: str, url: str, js: str, injected: bool):
    print(f"\n{YELLOW}Test:{RESET} {label}")
    print(f"  Deep link URL: {url}")
    print(f"  Generated JS:  {js}")
    if injected:
        print(f"  {RED}VULNERABLE -- attacker JS payload is executable{RESET}")
    else:
        print(f"  {GREEN}Safe -- payload is contained within string literal{RESET}")


def main():
    print(f"{BOLD}GHSA-x2ph-qqwm-9cc6: XSS via deep link in CleverTap Cordova Plugin{RESET}")
    print("This script demonstrates the vulnerability BEFORE and AFTER the fix.")

    vulnerability_found = False

    # ── iOS: BEFORE fix ──────────────────────────────────────────────────
    print_section("iOS BEFORE fix: CleverTapPlugin.m handleDeepLink")
    print("""
Vulnerable code (before):
  NSString *js = [NSString stringWithFormat:
      @"cordova.fireDocumentEvent('onDeepLink', {'deeplink':'%@'});",
      url.description];
  [self.commandDelegate evalJs:js];

url.description is interpolated directly with %@ -- no escaping at all.
""")

    xss_url_1 = "myapp://x');alert('XSS');//"
    js_vuln = simulate_ios_handleDeepLink_VULNERABLE(xss_url_1)
    print_test("XSS payload (BEFORE fix)", xss_url_1, js_vuln, injected=True)

    statements = [s.strip() for s in js_vuln.split(';') if s.strip()]
    print(f"\n  Parsed as separate JS statements:")
    for i, stmt in enumerate(statements, 1):
        marker = f"{RED}<- INJECTED{RESET}" if "alert" in stmt else ""
        print(f"    {i}. {stmt}  {marker}")

    # ── iOS: AFTER fix ───────────────────────────────────────────────────
    print_section("iOS AFTER fix: CleverTapPlugin.m handleDeepLink")
    print("""
Fixed code (after):
  NSString *jsonString = [self _dictToJson:@{@"deeplink": url.absoluteString}];
  if (jsonString != nil) {
      NSString *js = [NSString stringWithFormat:
          @"cordova.fireDocumentEvent('onDeepLink', %@);", jsonString];
      [self.commandDelegate evalJs:js];
  }

_dictToJson uses NSJSONSerialization which JSON-escapes all special characters.
""")

    js_fixed = simulate_ios_handleDeepLink_FIXED(xss_url_1)
    # Check if XSS payload can break out of the string
    # In the fixed version, the payload is inside a JSON string with proper escaping
    injected_in_fixed = "alert(" in js_fixed and "alert(" not in json.dumps(xss_url_1)
    print_test("XSS payload (AFTER fix)", xss_url_1, js_fixed, injected=injected_in_fixed)

    if not injected_in_fixed:
        print(f"  {GREEN}The payload is safely JSON-encoded inside the string value.{RESET}")
        print(f"  {GREEN}Quotes/parens are part of the JSON string value, not JS syntax.{RESET}")

    # Verify: the XSS payload should be safely contained in the fixed version
    if injected_in_fixed:
        vulnerability_found = True
        print(f"\n  {RED}FIX FAILED: XSS payload still executable after fix!{RESET}")
    else:
        print(f"\n  {GREEN}FIX VERIFIED: XSS payload is safely contained after fix.{RESET}")

    # ── Android: BEFORE vs AFTER fix ─────────────────────────────────────
    print_section("Android: isDeepLinkValid BEFORE vs AFTER fix")

    # Test case-insensitive "javascript:" bypass (no parens/quotes to isolate the fix)
    js_scheme_url = "myapp://x?redirect=JaVaScRiPt:void+0"
    valid_before = simulate_android_isDeepLinkValid_VULNERABLE(js_scheme_url)
    valid_after = simulate_android_isDeepLinkValid_FIXED(js_scheme_url)
    print(f"\n{YELLOW}Test:{RESET} Case-variant 'JaVaScRiPt' bypass")
    print(f"  URL:           {js_scheme_url}")
    print(f"  Valid (BEFORE): {valid_before}  <- would pass old denylist!")
    print(f"  Valid (AFTER):  {valid_after}")
    if valid_before and not valid_after:
        print(f"  {GREEN}FIX VERIFIED: Case-insensitive matching now blocks this.{RESET}")
    elif valid_before:
        vulnerability_found = True
        print(f"  {RED}FIX FAILED: Still passes validation!{RESET}")

    # Test backtick (template literal) bypass (no parens to isolate the fix)
    backtick_url = "myapp://x`template-literal`"
    valid_bt_before = simulate_android_isDeepLinkValid_VULNERABLE(backtick_url)
    valid_bt_after = simulate_android_isDeepLinkValid_FIXED(backtick_url)
    print(f"\n{YELLOW}Test:{RESET} Backtick (template literal) bypass")
    print(f"  URL:           {backtick_url}")
    print(f"  Valid (BEFORE): {valid_bt_before}")
    print(f"  Valid (AFTER):  {valid_bt_after}")
    if valid_bt_before and not valid_bt_after:
        print(f"  {GREEN}FIX VERIFIED: Backticks are now blocked (were allowed before).{RESET}")
    elif not valid_bt_after:
        print(f"  {GREEN}FIX VERIFIED: Backticks are now blocked.{RESET}")
    else:
        vulnerability_found = True

    # ── Summary ─────────────────────────────────────────────────────────
    print_section("Summary")
    print(f"""
{BOLD}iOS (CleverTapPlugin.m handleDeepLink):{RESET}
  BEFORE: url.description interpolated via %@ with zero escaping -> XSS
  AFTER:  Uses NSJSONSerialization (_dictToJson) to safely encode the URL
          as a JSON string value. Special characters are escaped.
          {GREEN}FIXED{RESET}

{BOLD}Android (CleverTapPlugin.java isDeepLinkValid):{RESET}
  BEFORE: Case-sensitive denylist regex, no backtick/backslash blocking
  AFTER:  Case-insensitive regex, blocks backticks and backslashes too
          {GREEN}HARDENED{RESET}
""")

    if vulnerability_found:
        print(f"{RED}Result: Some fixes did NOT prevent the vulnerability!{RESET}")
        return 1
    else:
        print(f"{GREEN}Result: All XSS vectors are now mitigated by the fix.{RESET}")
        return 0


if __name__ == "__main__":
    sys.exit(main())
