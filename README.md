# Browser-in-the-Browser (BiTB) Protection

A small defensive toolkit against Browser-in-the-Browser phishing attacks.

**Author:** Md Mahbubul Alam
**License:** MIT

## What is a Browser-in-the-Browser attack?

In a Browser-in-the-Browser (BiTB) attack, the attacker draws a fake
browser window inside their own webpage. The fake window looks exactly
like a real login popup. It even has a fake address bar showing a
trusted name, such as `accounts.google.com`.

You think you are logging in to Google. You are not. You are typing
your password into the attacker's webpage. The attacker receives your
password, logs in as you, changes the recovery email and phone number,
and takes over your account.

This is a phishing and social engineering attack. It does not break
the security of Google, Microsoft, or any other company. It tricks
the person.

A common target is a content creator or business owner. The attacker
sends a fake brand promotion or sponsorship offer. The message says
"log in to accept the deal." The link opens the fake login popup.
One login is enough to lose the whole account.

## How the attack works, step by step

1. The attacker sends you a link by email, message, or social media.
   The message creates urgency: a brand deal, a copyright warning,
   or an account problem.
2. You click the link and land on the attacker's webpage.
3. A login popup appears. It looks real. The fake address bar inside
   the popup shows the real domain, for example `accounts.google.com`.
4. You enter your email and password.
5. The attacker uses your password immediately, removes your recovery
   options, and locks you out.

## Warning signs

- **The login came from a link someone sent you.** This is the biggest
  warning sign. Real companies rarely ask you to log in from a message.
- **The drag test fails.** Try to drag the popup outside the browser
  window. A real login window can move anywhere on your screen. A fake
  one is trapped inside the webpage and cannot leave it.
- **Your password manager does not autofill.** A password manager only
  fills your password on the real domain. No autofill means wrong site.
  Stop and check.
- **The real address bar disagrees.** Look at the address bar at the
  very top of your browser, not the one inside the popup. If it shows
  a different website, the popup is fake.
- **You feel rushed.** Urgency is a tool of the attacker. Slow down.

## How to protect yourself

1. **Never log in from a sent link.** Close the page. Open the real
   website yourself by typing the address or using your own bookmark.
2. **Use a password manager.** Let it decide if the site is real.
3. **Use passkeys where available.** A passkey cannot be typed into a
   fake page. It only works on the real domain.
4. **Turn on two-factor authentication (2FA).** Use an authenticator
   app or a security key. Avoid SMS codes if you have a better option.
5. **Check the sender.** A brand deal from a random email address is
   not a brand deal. Verify through the brand's official website.
6. **Keep recovery options updated.** A recovery email and phone
   number you control can save your account.

## Files in this project

### `detector.js`

A defensive script that scans the page you are viewing for BiTB signs:

- Page text showing a trusted brand domain (for example `google.com`)
  while you are actually on a different website — a fake address bar.
- Password fields inside floating boxes drawn by the webpage.
- Frames loaded from other websites.
- Password forms that send data to a different site, or over plain
  `http` instead of `https`.

How to use it:

1. Open the suspicious page.
2. Open the browser console: press `F12`, then click **Console**.
3. Paste the contents of `detector.js` and press Enter.
4. Read the warnings. `[HIGH]` means do not enter your password.

The detector does not collect, send, or store any data. It only reads
the page structure and prints warnings in your own console.

Note: no detector is perfect. "No signs found" is not a guarantee
that a page is safe. Always check the real address bar yourself.

### `demo.html`

A safe educational demo page. Open it in any browser. It shows:

- A clearly labelled fake login popup simulation, watermarked
  "DEMO — DO NOT ENTER REAL PASSWORD". The inputs are disabled and
  the form sends nothing anywhere.
- An interactive drag test. Drag the fake window and see that it
  cannot leave the webpage area.
- A warning-signs checklist and a short quiz.

The page is fully self-contained. It loads no external resources
and collects no data.

### `test_detector.js`

Tests for the detection logic in `detector.js`, including the core
check: a page showing `accounts.google.com` while the real hostname
is something else must be flagged, and the real Google page must not
be flagged. Lookalike domains such as `google.com.evil-site.com`
and `evilgoogle.com` must also not be treated as Google.

Run the tests with Node.js:

```bash
node test_detector.js
```

### `LICENSE`

MIT license. You may use, copy, and share this project freely,
including for training and awareness programs.

## The one rule to remember

If a login popup appears after you clicked a link someone sent you,
close it. Open the real website yourself. That single habit stops
this attack.
