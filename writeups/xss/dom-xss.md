# DOM XSS

| Category | Difficulty |
|---|---|
| XSS | ⭐ |

## Challenge

Perform a DOM XSS attack with `<iframe src="javascript:alert(`xss`)">`.

## Recon

The search bar puts the search term in the URL (`/#/search?q=...`) and repeats it on the results page ("Search Results – *term*"). To check whether the value is HTML-encoded, I searched for a harmless tag:

```
<h1>test</h1>
```

The term was rendered as a real heading instead of literal text. So the input reaches the DOM as HTML, which means it is vulnerable to DOM-based XSS.

## Exploitation

Enter the payload into the search bar:

```html
<iframe src="javascript:alert(`xss`)">
```

The same attack also works as a link, since the payload lives entirely in the URL fragment:

```
http://localhost:3000/#/search?q=%3Ciframe%20src%3D%22javascript:alert(%60xss%60)%22%3E
```

An alert box with `xss` pops up and the challenge is solved.

## Why it works

The search component takes the `q` parameter and writes it into the page as trusted HTML. In Angular this happens when a value is passed through `DomSanitizer.bypassSecurityTrustHtml()` and bound with `[innerHTML]`. That bypass turns off Angular's built-in sanitisation, so the `<iframe>` element gets created. Its `src` uses the `javascript:` scheme, which runs the script.

The source is the URL and the sink is the DOM, and the server never sees the payload. That's what makes it **DOM-based** XSS rather than reflected XSS, and it's why server-side filters or a WAF wouldn't catch it.

An attacker could send a victim a crafted link and run JavaScript in the victim's session, for example to steal their token from `localStorage`.

## Remediation

- Render user input as text, not HTML: use Angular interpolation `{{ value }}` instead of `[innerHTML]`.
- Never call `bypassSecurityTrust*()` on data the user controls.
- Add a Content Security Policy that blocks inline scripts and `javascript:` URLs.

## References

- [OWASP: DOM Based XSS](https://owasp.org/www-community/attacks/DOM_Based_XSS)
- [OWASP DOM XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html)
- [Angular Security Guide](https://angular.dev/best-practices/security)
- [CWE-79](https://cwe.mitre.org/data/definitions/79.html)
