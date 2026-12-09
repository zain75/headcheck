'use strict';

// Copy-ready fixes for each check, for the three setups most small sites run on.
// {host} is replaced with the scanned host name in the interface.

const php = (body) => `// In your theme's functions.php, or a small custom plugin\nadd_action('send_headers', function () {\n${body}\n});`;

const FIXES = {
  https_available: [
    { label: 'Apache', code: 'sudo apt install certbot python3-certbot-apache\nsudo certbot --apache -d {host}' },
    { label: 'Nginx', code: 'sudo apt install certbot python3-certbot-nginx\nsudo certbot --nginx -d {host}' },
    {
      label: 'WordPress',
      note: 'Turn on the free SSL certificate in your hosting panel (most hosts offer Let\'s Encrypt). Then go to Settings → General and change both addresses to start with https://.',
    },
  ],
  http_redirect: [
    { label: 'Apache', code: '# In .htaccess\nRewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]' },
    { label: 'Nginx', code: 'server {\n    listen 80;\n    server_name {host};\n    return 301 https://$host$request_uri;\n}' },
    {
      label: 'WordPress',
      note: 'Set both addresses in Settings → General to https://, then add the Apache rule to your .htaccess file, or ask your host to "force HTTPS".',
    },
  ],
  tls_version: [
    { label: 'Apache', code: 'SSLProtocol -all +TLSv1.2 +TLSv1.3' },
    { label: 'Nginx', code: 'ssl_protocols TLSv1.2 TLSv1.3;' },
    { label: 'WordPress', note: 'This is set by your web host. Ask them to turn off TLS 1.0 and 1.1 and keep TLS 1.2 and 1.3.' },
  ],
  certificate: [
    { label: 'Apache', code: '# Renew now, then check that automatic renewal is scheduled\nsudo certbot renew\nsudo systemctl list-timers | grep certbot' },
    {
      label: 'Nginx',
      code: '# Use the full chain, not just the site certificate\nssl_certificate     /etc/letsencrypt/live/{host}/fullchain.pem;\nssl_certificate_key /etc/letsencrypt/live/{host}/privkey.pem;',
    },
    { label: 'WordPress', note: 'Renew or reissue the SSL certificate in your hosting panel, and make sure it covers this exact address (with or without www).' },
  ],
  hsts: [
    { label: 'Apache', code: 'Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"' },
    { label: 'Nginx', code: 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;' },
    { label: 'WordPress', code: php("    if (is_ssl()) {\n        header('Strict-Transport-Security: max-age=31536000; includeSubDomains');\n    }") },
  ],
  csp: [
    {
      label: 'Apache',
      code: `# Test first with Content-Security-Policy-Report-Only, then switch\nHeader always set Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"`,
    },
    {
      label: 'Nginx',
      code: `# Test first with Content-Security-Policy-Report-Only, then switch\nadd_header Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'" always;`,
    },
    {
      label: 'WordPress',
      code: php(`    // WordPress themes and plugins often need extra sources: start in report-only mode\n    header("Content-Security-Policy-Report-Only: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'");`),
    },
  ],
  frame: [
    { label: 'Apache', code: 'Header always set X-Frame-Options "SAMEORIGIN"' },
    { label: 'Nginx', code: 'add_header X-Frame-Options "SAMEORIGIN" always;' },
    { label: 'WordPress', code: php("    header('X-Frame-Options: SAMEORIGIN');") },
  ],
  nosniff: [
    { label: 'Apache', code: 'Header always set X-Content-Type-Options "nosniff"' },
    { label: 'Nginx', code: 'add_header X-Content-Type-Options "nosniff" always;' },
    { label: 'WordPress', code: php("    header('X-Content-Type-Options: nosniff');") },
  ],
  referrer: [
    { label: 'Apache', code: 'Header always set Referrer-Policy "strict-origin-when-cross-origin"' },
    { label: 'Nginx', code: 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;' },
    { label: 'WordPress', code: php("    header('Referrer-Policy: strict-origin-when-cross-origin');") },
  ],
  permissions: [
    { label: 'Apache', code: 'Header always set Permissions-Policy "camera=(), microphone=(), geolocation=()"' },
    { label: 'Nginx', code: 'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;' },
    { label: 'WordPress', code: php("    header('Permissions-Policy: camera=(), microphone=(), geolocation=()');") },
  ],
  cookies: [
    { label: 'Apache', code: '# Needs mod_headers\nHeader always edit Set-Cookie ^(.*)$ "$1; Secure; HttpOnly; SameSite=Lax"' },
    { label: 'Nginx', code: '# Nginx 1.19.3 or later, in the proxied location\nproxy_cookie_flags ~ secure httponly samesite=lax;' },
    { label: 'WordPress', code: '; In php.ini or .user.ini\nsession.cookie_secure = 1\nsession.cookie_httponly = 1\nsession.cookie_samesite = "Lax"' },
  ],
  server_version: [
    { label: 'Apache', code: '# In the main Apache config (not .htaccess)\nServerTokens Prod\nServerSignature Off' },
    { label: 'Nginx', code: 'server_tokens off;' },
    { label: 'WordPress', note: 'This comes from the web server, not WordPress. Ask your host to hide the server version.' },
  ],
  powered_by: [
    { label: 'Apache', code: 'Header always unset X-Powered-By\nHeader unset X-Powered-By' },
    { label: 'Nginx', code: 'fastcgi_hide_header X-Powered-By;\nproxy_hide_header X-Powered-By;' },
    { label: 'WordPress', code: '; In php.ini or .user.ini\nexpose_php = Off' },
  ],
  generator: [
    { label: 'Apache', note: 'This tag is added by your website software, not by Apache. Remove it in the CMS (see the WordPress tab for WordPress sites).' },
    { label: 'Nginx', note: 'This tag is added by your website software, not by Nginx. Remove it in the CMS (see the WordPress tab for WordPress sites).' },
    { label: 'WordPress', code: "// In your theme's functions.php\nremove_action('wp_head', 'wp_generator');\nadd_filter('the_generator', '__return_empty_string');" },
  ],
};

module.exports = { FIXES };
