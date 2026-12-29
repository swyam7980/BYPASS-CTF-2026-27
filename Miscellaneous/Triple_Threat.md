# Triple Threat

Category not given, 100 points

## Challenge

Author: devjr

Triple Threat — three arcade machines, one crown. Clear all three games in order (Buggy Racing → Ravi Follows → Rhythm Master) and the full flag assembles itself on the final win.

Every machine must be genuinely beaten — no shortcuts, nothing to inspect but your own skill. Your run is yours alone; progress never leaks between teams.

Flag format: BYPASS_CTF{...}

## Files

There is no handout. The challenge is a website, https://games.isdf.tech.

| File | What it is |
|---|---|
| `NOTES.md` | Working notes from the play-through |
| `site/` | Saved copies of the game pages and their scripts |
| `solve/racing_lap.js` | Console script that drives a lap of Buggy Racing |

## Analysis

`/api/gauntlet/enter` starts an anonymous session, and `/gauntlet` loads each game in an iframe. The page polls `/api/gauntlet/state`, which reports `racing`, `ravi`, `rhythm`, `all` and `flag`. The server sends the flag once all three games are marked complete.

A game's completion message to the parent page only triggers a refresh, so it does not grant progress.

## Solution

The full solve is not recorded in this folder. The notes cover two cleared games and a bug that blocked the third. The games were played through their normal pages, with scripts pressing the games' own keys. No win events were posted by hand.

### Buggy Racing: not cleared in the notes

The route has three gates: START (-27, 180), CHECKPOINT (-50, -5) and FINISH (-104, -189). A full lap took about 85 seconds. The server accepted `start` and `checkpoint`, but FINISH did not register.

The cause is in the game's client code:

- `onFinish` fires only while `checkpoint` is non-zero.
- The checkpoint pop-up has a 3-second timer that sets `checkpoint` back to 0.
- FINISH is about 480 units of track further on, so the value is always 0 on arrival.

The state after crossing FINISH was `checkpoint: 0`, `bestCheckpoint: 53282`, `finished: 0`.

`solve/racing_lap.js` was written after that. It follows a fixed route using the `w`, `a`, `d` and space keys, and waits for the train at the crossing. It also changes the game client in one way: it blocks the 3-second timer, so the checkpoint value survives until FINISH. The folder does not record the result of running it.

### Ravi Follows: cleared

The player starts in the cellar, with stairs up near (-4.4, 19). The real Ravi is `GuardKishan`, at about (1.2, 25.4) on the ground floor. The question put to him has to mention NEET. The run used "What about the NEET paper leak?" and scored 3000 out of 3000.

### Rhythm Master: cleared

The song has 334 notes over 211 seconds on the keys D, F, J and K. The server issues the note list and tracks each hit. It reported `rhythm: true` at the end.

## Flag

No flag is recorded in this folder or in the progress notes.

## Verification and dead ends

Last state recorded in the notes: `racing` false, `ravi` true, `rhythm` true, `flag` null.

The challenge is listed as solved on the team's scoreboard, but nothing here shows how the last stage was completed.

The final Rhythm Master score was not read. The last reading was 221 hits and 0 misses at 150 seconds.

The gauntlet page carries a hidden `human-play-only` notice that disallows automated solving. The notes record that the organisers gave permission for the approach used here. Anyone repeating it should get their own permission first.
