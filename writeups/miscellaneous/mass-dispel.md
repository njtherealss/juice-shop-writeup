# Mass Dispel

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Miscellaneous | ⭐ | n/a (UI feature) | n/a | n/a |

> **TL;DR:** With several "Challenge solved" notifications on screen, **Shift + click** on one ✕ closes them all at once. A hidden convenience feature, not a vulnerability.

## My approach

I solved a few more challenges without closing their notifications, so several were stacked on screen. Then I tried modifier keys while clicking ✕. **Ctrl + click** only closed one, and **Shift + click** closed them all and solved the challenge.

## Exploit

1. Get at least two "Challenge solved" notifications on screen at once.
2. Hold **Shift** and click ✕ on any of them.

## How it works

[`challenge-solved-notification.component.html#L25`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/frontend/src/app/challenge-solved-notification/challenge-solved-notification.component.html#L25)

```html
<button id="closeButton" (click)="closeNotification($index, $event.shiftKey)">X</button>
```

[`challenge-solved-notification.component.ts#L110-L118`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/frontend/src/app/challenge-solved-notification/challenge-solved-notification.component.ts#L110-L118)

```ts
closeNotification (index: number, shiftKey = false) {
  if (shiftKey) {
    this.io.socket().emit('verifyCloseNotificationsChallenge', this.notifications)
    this.notifications = []          // close all
  } else {
    this.notifications.splice(index, 1)  // close one
  }
}
```

The click handler passes along whether Shift was held. If it was, every notification is cleared. The server marks the challenge solved when more than one notification was closed this way.

## Is it a vulnerability?

**No.** It's an intentional feature, and it gives the user no access, data or capability they didn't already have. Closing your own notifications in your own browser can't harm anyone else. The challenge exists to teach a recon habit: **apps often hide functionality behind keyboard shortcuts, modifier keys or right-clicks**, and testers should look for it, because sometimes hidden features *do* expose admin or debug functions.
