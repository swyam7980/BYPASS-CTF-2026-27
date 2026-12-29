# Need To Know

Web, 250 points

## Challenge

A regional ops dashboard that a few teams use to keep tabs on fleet status day to day. The page itself is tidy -- a couple of stat tiles, nothing more. But browsers these days are handed a lot more than what actually gets drawn on screen, and not everyone who built this remembered that.

Somewhere in what your browser already downloaded is a function this dashboard would rather you not call yourself.

There is no handout, only the live target.

## Analysis

The site is a Next.js app called Northfall Ops. It uses server actions: functions that run on the server, which the browser calls by a 40-character ID. Those IDs have to be in the client bundle, so anyone who can load the page can read them.

The dashboard chunk contains six:

| ID | Use in the chunk |
|---|---|
| `607f7769e56d192f55e330682d03024a29b94c9d` | "Rotate Telematics Master Key" button; shows `status` and `masterKey` |
| `7fb44debca576332c92361f2f1de62b7a91422f1` | Loads the fleet overview numbers |
| `83b3e16a42b36bd72d5c05c2b29946080843c8f9` | "View Maintenance Queue" button |
| `0432e71d89b082111f62fdd3f6956abbadbbf9e3` | Log out form |
| `1a1447b3c9cb14ab92595ef4126da3cda3bcd839` | Created but never used |
| `a5b8c1700254906b8b9f3e720dd2717f4fdb6f17` | Created but never used |

The first one fits the hint about "a function this dashboard would rather you not call yourself". Its button is in an "Admin Tools" panel that is only drawn for admins:

```js
"admin"===c&&(0,n.jsx)(d,{})
```

That check runs in the browser. An operator does not see the panel, but still downloads the ID of the action behind it. The action's result includes a field named `masterKey`:

```js
let e=await l();t(t=>[...t,"rotateMasterKey -> ".concat(e.status,": ").concat(e.masterKey)])
```

The session cookie is also readable. For the operator account it is the username and role in plain text, with no visible signature:

```
mf_session=<USERNAME>%3Aoperator
```

## Solution

1. Sign in as an ordinary operator and save the dashboard page.
2. List the script chunks under `/_next/static/chunks/` that the page loads, and download them. Only the one for `app/dashboard/page` has application code; the rest is framework and loader code.
3. In that chunk, find the admin panel, the role check and the server action IDs above.

The remaining step, calling the `rotateMasterKey` action, is not covered here: no request or response was recorded. Two points are therefore inferred from the names and the hint, not shown: that this action is the function the description refers to, and that the server does not repeat the role check.

## Flag

The flag value is not included in this writeup.
