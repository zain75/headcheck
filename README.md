# Headcheck

Headcheck checks how well a website protects its visitors. You enter an address and get a grade from A+ to F, a plain-language explanation of every result, and a copy-ready fix for Apache, Nginx or WordPress.

I built it because most of the small-business sites I've worked on over the years had the same handful of problems: no HSTS, no Content-Security-Policy, cookies without the right flags, and a server that announces its exact version to anyone who asks. None of these are hard to fix, but site owners rarely know they exist. Headcheck makes them visible and explains them in words a non-developer can follow.

## What it checks

Fourteen checks in four groups, each scored and weighted by how much it matters.

| Group | Checks | Points |
|---|---|---|
| HTTPS and certificate | HTTPS in use, HTTP redirects to HTTPS, TLS version, certificate trusted and not about to expire | 30 |
| Security headers | Strict-Transport-Security, Content-Security-Policy (including unsafe-inline, unsafe-eval and wildcard sources), clickjacking protection, X-Content-Type-Options, Referrer-Policy, Permissions-Policy | 50 |
| Cookies | Secure, HttpOnly and SameSite on every cookie the page sets | 10 |
| Information leaks | Server version, X-Powered-By and similar headers, CMS version in the generator tag | 10 |

A site without HTTPS always gets an F, and a site with an untrusted certificate can't score above D, because visitors would hit a browser warning before seeing anything else.

It also detects the platform (WordPress, Shopify, Wix, Squarespace, Drupal, Joomla, Webflow) and shows the raw response headers, with security headers and leaky headers highlighted.

## Passive by design

Headcheck makes the same request a browser makes when you open a page: one GET for the HTTPS version and one for the plain-HTTP version to check the redirect. It doesn't probe paths, guess passwords, send payloads or crawl the site. That keeps it safe to run on any public website, the same way services like the Mozilla Observatory are.

Anything beyond this, such as vulnerability scanning or penetration testing, needs the site owner's written permission, and Headcheck deliberately doesn't do it.

## Keeping the scanner itself secure

A tool that fetches any URL you give it is an obvious target for server-side request forgery (SSRF): someone types `http://169.254.169.254/` or `http://localhost:6379/` and uses your server to reach things that should never be public. Headcheck defends against that in several layers:

- **Every DNS answer is checked.** If a host name resolves to a private, loopback, link-local, carrier-grade NAT, multicast or other reserved address (IPv4 and IPv6, including IPv4-mapped and NAT64 forms), the request is refused.
- **The check happens at connection time.** Validation runs inside the socket's own DNS lookup, so a DNS rebinding attack can't pass the check with a public address and then connect to an internal one.
- **Redirects are followed one hop at a time**, and each hop goes through the same checks, so a public site can't bounce the scanner to an internal address.
- **Only http and https on ports 80 and 443** are allowed, and addresses with embedded usernames or passwords are rejected.
- **Timeouts and a size cap** stop slow or huge responses from tying up the server.
- **A per-IP rate limit** keeps the tool from being used to hammer other sites.

The interface is hardened too. The scanned site's headers are untrusted input, so the front end only ever inserts them as text, never as HTML. The app sends its own strict Content-Security-Policy (no inline scripts or styles, no third-party sources), HSTS, clickjacking protection and the other headers it checks for. The fonts are self-hosted, so no visitor data goes to a font CDN. Run Headcheck on its own deployment and it scores A+.

The SSRF protections are covered by the test suite (`test/ip.test.js` and `test/scan.test.js`).

## How it's built

- Node.js 18 or later, with **no runtime dependencies**: only Node's built-in `http`, `https`, `dns` and `net` modules. Fewer packages means a smaller supply-chain attack surface.
- A plain HTML, CSS and JavaScript front end, with no framework and no build step apart from copying two open-source fonts (Archivo and IBM Plex Mono, both under the SIL Open Font License).
- `api/scan.js` runs as a serverless function on Vercel, or inside the small local server in `server.js`.

```
api/scan.js        API endpoint: GET /api/scan?url=example.com
lib/fetch.js       Safe HTTP client (SSRF guard, redirects, timeouts)
lib/ip.js          Private and reserved address detection
lib/checks.js      The checks, scoring and grading (pure functions)
lib/fixes.js       Fix snippets for Apache, Nginx and WordPress
lib/scan.js        Runs a scan and assembles the report
public/            The interface
test/              Unit tests (node --test)
```

## Run it locally

```bash
git clone https://github.com/zain75/headcheck.git
cd headcheck
npm install
npm run build
npm start
```

Then open http://localhost:3000.

To scan sites on your own machine or local network while developing, start it with `ALLOW_PRIVATE_TARGETS=1 npm start`. Never set that on a public deployment, because it turns off the SSRF protection.

## Run the tests

```bash
npm test
```

## Deploy

The repository is ready for Vercel: import it, keep the default settings, and deploy. `vercel.json` sets the build command, the output folder and the security headers. The in-memory rate limit is per serverless instance, so for heavy public use add Vercel's own firewall rate limiting on top.

## Limitations

Headcheck looks at what any browser receives from the page you enter. A good grade means the basics are in place, not that the site is secure: it says nothing about outdated plugins, weak passwords, server misconfigurations behind the scenes or flaws in the application's own code. For that you need a proper security audit.

## Author

Built by Zain ul Abdin, a web developer with more than seven years of experience and an MSc Computer Security student at EPITA in Paris. I'm looking for a 6-month cybersecurity internship in France.

[LinkedIn](https://www.linkedin.com/in/zainulabdinofficial/) · [thezainf7@gmail.com](mailto:thezainf7@gmail.com)

## License

MIT
