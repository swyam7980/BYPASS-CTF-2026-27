# Build Games

Web | 100 points | Author: devjr

## Challenge

Build Games is our brand-new browser arcade: sign in, climb the leaderboard, and play.

Demo account: published in the challenge statement on the platform.

URL: http://20.207.193.56:8081

Flag format: `BYPASS_CTF{...}`

## Files

There is no handout, only the web address and a demo account given in the challenge statement.

## Analysis

Build Games is a small arcade site with a sign-in page, a list of players and a leaderboard. Its error pages, headers and ETag style match Express on Node.

The bug is an insecure direct object reference. Each player has a card at `/player/:id`, and the card page includes that player's "Private vault". The server checks that the visitor is signed in, but not that the card belongs to them.

## Solution

### 1. Look at the site signed out

A small set of GET requests showed what is public:

| Route | Result |
|---|---|
| `/` | 200, the sign-in form, which posts to `/login` |
| `/register` | 200, the registration form |
| `/login` | 404 to GET |
| `/robots.txt`, `/sitemap.xml`, `/favicon.ico`, `/package.json`, `/static/app.js` | 404 |
| `/leaderboard`, `/game`, `/games`, `/play`, `/admin`, `/profile` | 404 |
| `/api`, `/api/me`, `/api/leaderboard`, `/api/games` | 404 |

The two public pages contain no JavaScript, HTML comments or source maps, so the rest had to be seen from a signed-in session.

### 2. Sign in and read the arcade page

After signing in with the demo account, `/arcade` shows:

- a "My player card" link to `/player/8`
- links to the cards of the other listed players
- one player, `BuildGamesStaff`, marked "private" and without a link

The ids are small and sequential. Id 1 is the first one missing from the linked cards, which makes it the likely staff account.

### 3. Compare two cards

| Request | Result |
|---|---|
| `GET /player/8` | the demo account's own card, with placeholder vault text |
| `GET /player/1` | 200, the staff card, with its vault text |

Both requests used the same session. The staff vault reads "Staff arcade master code:" followed by the flag.

To reproduce it, sign in with the demo account and open:

```
http://20.207.193.56:8081/player/1
```

### Fix

The server should compare the requested id with the signed-in user before it includes the vault in the page. Leaving out the link to the staff card does not protect it.

## Flag

```
BYPASS_CTF{1d0r_pl4y3r_l0ck3r_1d_sw4p}
```

## Verification and dead ends

Verified:

- The flag was read directly from the vault on the `/player/1` page.
- The demo account's own card, fetched in the same session, shows only placeholder text. The flag therefore comes from the staff record.

Inferred:

- The use of Express, from the style of the error pages and headers.

Not tested: the page describes `POST /api/score` as an honour system, and it was not used. The games are embedded from third-party hosts, which were treated as out of scope.
