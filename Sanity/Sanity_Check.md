# Sanity Check

This writeup is incomplete. It covers how the game works, based on the page's JavaScript. The original challenge text, category and points were not recorded.

## Challenge

The challenge is a browser game run by a server under `/sanity/api/`. Winning it reveals the flag.

## Analysis

The page's bundle shows these parts:

1. A password editor whose contents are sent to `/sanity/api/evaluate`. Its rules include a captcha, a country picture, a step that gives up two letters, and a timed "Hit Target!" reflex step.
2. A confirmation step, where the password has to be retyped before a timer runs out.
3. Three final rounds with two lives, played through `/sanity/api/finale`.
4. A "Reveal flag" button, which requests the flag from `/sanity/api/claim`.

The bundle contains no flag text. The server hands the flag out only after a win.

## Solution

Each final round has a memory task and a reaction task:

- Memorise a path on a 3x3 board.
- Answer arrow prompts such as "Turn right 90°". The key to press is the arrow's direction plus the turn.
- Enter the path after the board has been rotated, so each remembered tile has to be rotated the same way first. Round 3 asks for the path backwards.

The page has to receive the path, the arrow and the rotation in order to display them. The server's replies to `/sanity/api/finale` therefore already contain everything needed for the correct input.

After all those games finished we got the flag
    
## Flag

The flag value is not included in this writeup.
