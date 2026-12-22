// The only stylesheet, served by this server: no third-party scripts, styles or fonts.

export const STYLE = `:root {
  color-scheme: light dark;
  --bg: #f5f6f8; --fg: #191c20; --muted: #5d636c; --line: #dde0e5; --card: #ffffff;
  --accent: #2f55c4; --accent-fg: #fff; --ok: #2b7a3d; --bad: #b0322b; --soft: #eceef2;
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #121418; --fg: #e6e8eb; --muted: #9aa1ab; --line: #2a2e35; --card: #1a1d22;
    --accent: #8fb0ff; --accent-fg: #0d1630; --ok: #7cc98c; --bad: #f08a83; --soft: #23272e;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--fg); line-height: 1.5; font-size: 15px; }
a { color: var(--accent); }
header.top { border-bottom: 1px solid var(--line); background: var(--card); }
header.top .bar { max-width: 76rem; margin: 0 auto; padding: .6rem 1rem; display: flex; flex-wrap: wrap; align-items: center; gap: .4rem 1.1rem; }
header.top .brand { font-weight: 700; color: var(--fg); text-decoration: none; overflow-wrap: anywhere; }
header.top nav { display: flex; gap: .9rem; flex: 1; flex-wrap: wrap; }
header.top nav a { color: var(--muted); text-decoration: none; }
header.top nav a[aria-current] { color: var(--fg); font-weight: 600; }
main { max-width: 76rem; margin: 0 auto; padding: 1.3rem 1rem 3rem; }
footer { max-width: 76rem; margin: 0 auto; padding: 1rem; color: var(--muted); font-size: .8rem; }
h1 { font-size: 1.45rem; margin: .2rem 0 .6rem; overflow-wrap: anywhere; }
h2 { font-size: 1.1rem; margin: 1.8rem 0 .6rem; }
p { margin: .4rem 0; }
.muted { color: var(--muted); }
.small { font-size: .85rem; }
.wrap { overflow-wrap: anywhere; word-break: break-word; }
.card { background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 1rem 1.1rem; }
.narrow { max-width: 28rem; margin: 2rem auto; }
.grid { display: grid; gap: .2rem 1rem; grid-template-columns: repeat(auto-fill, minmax(13rem, 1fr)); }
.stat .value { font-size: 1.3rem; font-weight: 650; font-variant-numeric: tabular-nums; }
form { margin: .4rem 0; }
form.inline { display: inline; margin: 0; }
label { display: block; font-size: .86rem; font-weight: 600; margin: .7rem 0 .25rem; }
label.check { display: inline-flex; gap: .35rem; align-items: center; font-weight: 400; margin-right: 1rem; }
.hint { font-weight: 400; color: var(--muted); font-size: .8rem; }
fieldset { border: 1px solid var(--line); border-radius: 8px; margin: .7rem 0; padding: .2rem .8rem .6rem; }
input:not([type=checkbox]), select, textarea {
  width: 100%; font: inherit; color: var(--fg); background: var(--bg); border: 1px solid var(--line); border-radius: 8px; padding: .45rem .55rem;
}
textarea { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: .85rem; }
button, a.button {
  display: inline-block; font: inherit; font-weight: 600; margin-top: .8rem; padding: .45rem .95rem; border-radius: 8px; border: 1px solid var(--accent);
  background: var(--accent); color: var(--accent-fg); cursor: pointer; text-decoration: none;
}
form.inline button { margin: 0; padding: .2rem .6rem; font-size: .85rem; background: transparent; color: var(--accent); }
button.danger { background: var(--bad); border-color: var(--bad); color: #fff; }
button.link { background: none; border: 0; color: var(--muted); padding: 0; margin: 0; font-weight: 400; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.scroll { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--line); border-radius: 10px; }
th, td { text-align: left; padding: .45rem .6rem; border-bottom: 1px solid var(--line); vertical-align: top; }
th { font-size: .8rem; color: var(--muted); font-weight: 600; }
td.num { font-variant-numeric: tabular-nums; }
code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: .85rem; }
pre { background: var(--soft); border-radius: 8px; padding: .6rem .8rem; overflow-x: auto; margin: .3rem 0; white-space: pre-wrap; overflow-wrap: anywhere; }
pre.secret { font-size: 1rem; user-select: all; }
.badge { display: inline-block; font-size: .78rem; padding: 0 .45rem; border-radius: 99px; background: var(--soft); color: var(--muted); }
.badge.ok { color: var(--ok); }
.badge.bad { color: var(--bad); }
.error { color: var(--bad); font-weight: 600; }
dl.facts { display: grid; grid-template-columns: max-content 1fr; gap: .3rem 1rem; }
dl.facts dt { color: var(--muted); }
dl.facts dd { margin: 0; min-width: 0; }
@media (max-width: 40rem) {
  dl.facts { grid-template-columns: 1fr; }
  dl.facts dd { margin-bottom: .4rem; }
}
`;
