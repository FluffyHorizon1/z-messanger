'use strict';

// Static pages the relay serves alongside the WebSocket endpoint.
//
// These exist so zmessengers.com can host the public site — landing page,
// privacy policy (Google Play requires a public privacy-policy URL) and the
// pages the ad sitelinks point at — without any extra hosting. Everything is
// an embedded string: no filesystem reads, no templating, nothing dynamic, so
// the relay's zero-disk guarantee is untouched.
//
// COLOURS: the custom properties below are the app's own palettes, copied
// from app/lib/ui/theme.dart. Both are WCAG AA verified by app/tool/contrast.py
// and server/test/pages.test.js fails if the two ever drift apart, so the site
// cannot quietly stop matching the product.

const STYLE = `
  /* No webfont. A request to a third party on a page that says Z collects
     nothing would be a contradiction, so the type is what the reader already
     has: a system sans for prose, and the system monospace as the voice of the
     machine — the mark, the relay frame, anything the software itself says. */
  :root {
    color-scheme: dark light;
    --bg: #050810; --surface: #0A1220; --surface-alt: #111C2C;
    --accent: #00B4FF; --on-accent: #031626;
    --text: #E9F1F8; --text-dim: #7C91A6; --divider: #15202E;
    --ok: #3DD68C; --warn: #FFB300; --danger: #FF6B70;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    --mono: ui-monospace, "SF Mono", SFMono-Regular, "Cascadia Mono", Menlo, Consolas, monospace;
    --rule: color-mix(in srgb, var(--accent) 26%, transparent);
    --wash: color-mix(in srgb, var(--accent) 8%, transparent);
  }
  @media (prefers-color-scheme: light) {
    :root {
      --bg: #F3F7FB; --surface: #FFFFFF; --surface-alt: #E9F1F8;
      --accent: #006FA8; --on-accent: #FFFFFF;
      --text: #0A1628; --text-dim: #4E6274; --divider: #D5DEE7;
      --ok: #1B7036; --warn: #8A5300; --danger: #C1272D;
    }
  }
  * { margin: 0; padding: 0; box-sizing: border-box; }
  html { -webkit-text-size-adjust: 100%; }
  body {
    background: var(--bg); color: var(--text);
    font-family: var(--sans); font-size: 17px; line-height: 1.6;
    -webkit-font-smoothing: antialiased;
  }
  .wrap { max-width: 660px; margin: 0 auto; padding: 32px 22px 96px; }
  a { color: var(--accent); text-decoration: none; }
  p a, li a { border-bottom: 1px solid var(--rule); }
  a:hover { color: var(--accent); }
  p a:hover, li a:hover { border-bottom-color: var(--accent); }
  :focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; border-radius: 3px; }

  /* Navigation: the mark is set in mono because it is the software's own
     name for itself, and the links sit on the baseline beside it. */
  nav {
    display: flex; align-items: baseline; flex-wrap: wrap; gap: 6px 18px;
    padding-bottom: 18px; border-bottom: 1px solid var(--divider);
  }
  nav .mark {
    font-family: var(--mono); font-weight: 600; font-size: 19px;
    color: var(--accent); letter-spacing: 0.06em; margin-right: 8px;
  }
  nav a { color: var(--text-dim); font-size: 13.5px; }
  nav a:hover, nav a[aria-current] { color: var(--text); }
  nav a[aria-current] { box-shadow: 0 1px 0 var(--accent); }

  h1 {
    font-size: 33px; font-weight: 650; line-height: 1.12;
    margin: 34px 0 14px; letter-spacing: -0.021em; text-wrap: balance;
  }
  h2 {
    font-size: 15px; font-weight: 650; margin: 44px 0 12px;
    letter-spacing: -0.005em; color: var(--text);
    padding-top: 14px; border-top: 1px solid var(--divider);
  }
  h3 { font-size: 16px; font-weight: 650; margin: 22px 0 4px; }
  p, li { color: var(--text-dim); }
  p { margin: 11px 0; max-width: 62ch; }
  .lead { font-size: 19px; line-height: 1.5; color: var(--text); text-wrap: pretty; }
  .muted { color: var(--text-dim); font-size: 14px; }
  ul { padding-left: 19px; margin: 12px 0; max-width: 62ch; }
  li { margin: 8px 0; }
  b, strong { color: var(--text); font-weight: 650; }

  /* The relay frame: the one loud element on the site. Everything the server
     holds for a message in flight, set as the software would print it. */
  .frame {
    font-family: var(--mono); font-size: 13.5px; line-height: 1.75;
    background: var(--surface); border: 1px solid var(--divider);
    border-left: 2px solid var(--accent);
    border-radius: 4px; padding: 16px 18px; margin: 22px 0 10px;
    overflow-x: auto; color: var(--text-dim);
  }
  .frame .k { color: var(--accent); }
  .frame .v { color: var(--text); }
  .frame .gone {
    color: var(--danger); background: color-mix(in srgb, var(--danger) 11%, transparent);
    padding: 0 5px; border-radius: 3px;
  }
  .caption { font-size: 13.5px; color: var(--text-dim); margin: 0 0 4px; }

  .card {
    background: var(--surface); border: 1px solid var(--divider);
    border-radius: 8px; padding: 16px 18px; margin: 12px 0;
  }
  .card h3 { margin-top: 0; }
  .card p { margin-bottom: 0; }
  .grid { display: grid; gap: 12px; }
  @media (min-width: 620px) { .grid.two { grid-template-columns: 1fr 1fr; } }

  .btns { display: flex; flex-wrap: wrap; gap: 10px; margin: 24px 0 10px; }
  .btn {
    display: inline-block; padding: 11px 18px; border-radius: 7px;
    background: var(--accent); color: var(--on-accent);
    font-weight: 650; font-size: 15px; border: 1px solid var(--accent);
  }
  .btn.alt { background: transparent; color: var(--text); border-color: var(--divider); }
  .btn.alt:hover { border-color: var(--rule); }
  .btn:hover { filter: brightness(1.07); }

  code {
    font-family: var(--mono); font-size: 0.87em;
    background: var(--surface-alt); border: 1px solid var(--divider);
    border-radius: 4px; padding: 1px 5px; color: var(--text);
  }
  pre {
    background: var(--surface); border: 1px solid var(--divider);
    border-left: 2px solid var(--divider);
    border-radius: 4px; padding: 14px 16px; margin: 14px 0;
    overflow-x: auto; font-size: 13.5px; font-family: var(--mono);
    line-height: 1.7;
  }
  pre code { background: none; border: none; padding: 0; }

  /* Numbers only where the content really is a sequence. */
  .steps { counter-reset: s; list-style: none; padding-left: 0; }
  .steps li {
    counter-increment: s; position: relative;
    padding-left: 34px; margin: 15px 0;
  }
  .steps li::before {
    content: counter(s); position: absolute; left: 0; top: 2px;
    font-family: var(--mono); font-size: 13px; font-weight: 600;
    color: var(--accent);
  }
  .yes::before, .no::before {
    font-family: var(--mono); font-weight: 600; margin-right: 9px;
  }
  .yes::before { content: "\\2713"; color: var(--ok); }
  .no::before  { content: "\\2715"; color: var(--danger); }
  .note {
    background: var(--wash); border: 1px solid var(--divider);
    border-left: 2px solid var(--warn);
    padding: 13px 16px; margin: 20px 0; border-radius: 0 6px 6px 0;
  }
  .note p:first-child { margin-top: 0; }
  .note p:last-child { margin-bottom: 0; }

  /* Off-screen until focused, so keyboard users can skip the nav. */
  .skip {
    position: absolute; left: 8px; top: 8px; z-index: 2;
    padding: 8px 12px; border-radius: 6px;
    background: var(--accent); color: var(--on-accent); font-weight: 650;
    transform: translateY(-200%);
  }
  .skip:focus { transform: none; }

  footer { margin-top: 60px; border-top: 1px solid var(--divider); padding-top: 20px; }
  footer .cols { display: flex; flex-wrap: wrap; gap: 7px 20px; margin-bottom: 14px; }
  footer a { font-size: 13.5px; color: var(--text-dim); }
  footer a:hover { color: var(--text); }
  @media (prefers-reduced-motion: reduce) { * { transition: none !important; animation: none !important; } }
`;

const RELEASES = 'https://github.com/FluffyHorizon1/z-messenger/releases/latest';
const PLAY = 'https://play.google.com/store/apps/details?id=com.zmessenger.www';
const REPO = 'https://github.com/FluffyHorizon1/z-messenger';

// Every page that is served. The footer is generated from this list, so a page
// can never be added without becoming reachable, and the ad sitelinks can never
// point at a path the relay does not answer.
// The tab icon. Same mark and colours as the app launcher icon, but with a
// heavier stroke: the launcher glyph covers about three per cent of its tile,
// which disappears at the 16px a browser tab actually renders. Both formats
// are embedded, so the relay still reads nothing from disk — SVG for anything
// modern, and ICO for the browsers and bookmark managers that only ever ask
// for /favicon.ico.
const FAVICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
<rect width="64" height="64" rx="14" fill="#050810"/>
<path d="M17 16h30v8L31 40h16v8H17v-8l16-16H17z" fill="#00B4FF"/>
</svg>
`;

const FAVICON_ICO = Buffer.from(
  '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',
  'base64'
);


// Share card (1200x630) and the iOS home-screen icon (180x180). Embedded,
// like the favicon, so the relay still reads nothing from disk. The HTML
// only links them; neither is inlined into a page.
const OG_PNG = Buffer.from([
  'iVBORw0KGgoAAAANSUhEUgAABLAAAAJ2CAIAAADAIuwLAAB3A0lEQVR42u3dd1wT5wPH8SdA2BtxgAwHispQFFC07r1Xa9XaXdva',
  '1lq77batdldba+2wQ61t3XsC7r3ArTgAByp7yQ6/P2Lzw9wlBCQx4uf98g98crlcnjz35L65555TiDXlQo5ypJsAAAAAANReFlQB',
  'AAAAABAIAQAAAAAEQgAAAAAAgRAAAAAAQCAEAAAAABAIAQAAAAAEQgAAAAAAgRAAAAAAQCAEAAAAABAIAQAAAAAEQgAAAAAAgRAA',
  'AAAAQCAEAAAAABAIAQAAAAAEQgAAAAAAgRAAAAAAQCAEAAAAABAIAQAAAAAEQgAAAAAAgRAAAAAAQCAEAAAAABAIAQAAAAAEQgAA',
  'AAAAgRAAAAAACIQAAAAAAAIhAAAAAIBACAAAAAAgEAIAAAAACIQAAAAAAAIhAAAAAIBACAAAAAAgEAIAAAAACIQAAAAAAAIhAAAA',
  'AIBACAAAAAAgEAIAAAAACIQAAAAAAAIhAAAAAIBACAAAAAAgEAIAAAAACIQAAAAAAAIhAAAAAIBACAAAAAAgEAIAAAAACIQAAAAA',
  'AAIhAAAAAIBACAAAAAAEQgAAAAAAgRAAAAAAQCAEAAAAABAIAQAAAAAEQgAAAAAAgRAAAAAAQCAEAAAAABAIAQAAAAAEQgAAAAAA',
  'gRAAAAAAQCAEAAAAABAIAQAAAAAEQgAAAAAAgRAAAAAAQCAEAAAAABAIAQAAAAAEQgAAAAAAgRAAAAAAQCAEAAAAABAIAQAAAAAE',
  'QgAAAAAAgRAAAAAAQCAEAAAAABAIAQAAAIBACAAAAAAgEAIAAAAACIQAAAAAAAIhAAAAAIBACAAAAAAgEAIAAAAACIQAAAAAAAIh',
  'AAAAAIBACAAAAAAgEAIAAAAACIQAAAAAAAIhAAAAAIBACAAAAAAgEAIAAAAACIQAAAAAAAIhAAAAAIBACAAAAAAgEAIAAAAACIQA',
  'AAAAAAIhAAAAAIBACAAAAAAgEAIAAAAACIQAAAAAQCAEAAAAABAIAQAAAAAEQgAAAAAAgRAAAAAAQCAEAAAAABAIAQAAAAAEQgAA',
  'AAAAgRAAAAAAQCAEAAAAABAIAQAAAABmx4oqkKXqNqbshR9qMnkv/dry70+oWAAAAADmgzOEAAAAAEAgBAAAAAAQCAEAAAAABEIA',
  'AAAAAIEQAAAAAFCLMMuojqC8a5nFkehqPLG8jk/pp+uFpVLyQDm1CgAAAIBAeC8oLhTFhdV4nurJz2TSoKrMYvcyKhUAAACAWWHI',
  'aE0qb9FBFTVMppY3zFUkn6J+AAAAABAIaymFRdmTn8mU56Zb/jud6gEAAABAIKy1VD3GlTcKkZZbLvxU5GdRPwAAAAAIhLWUnVPZ',
  '6HekxYqLRy2i/6R6AAAAABAIa62yh94ULp7Scsu5b4pyFfUDAAAAgEBYO5V7NVX1Hy9TuTuWKE7vpX4AAAAAEAhrrbLHp8ncaqLo',
  'psX896kcAAAAAATCWqu8TY/ysF7ScsulXysyUqgfAAAAAATCWspSWfa4zC0lFNcuWqz+geoBAAAAQCCstVT9nin3DpCp1j/fESVF',
  '1A8AAAAAAmEt5eRR9uAb0mJFXIzFgfVUDwAAAAACYa1VNuZd4eAiKS2x/P1tKgcAAAAAgbDWKvcPUvV8VKZC1/2suJJA/QAAAAAg',
  'ENZaZU9+JhSS2su6YbnocyoHAAAAAIGw1lJ1GFresqO03PKvqaIgl/oBAAAAQCCspZQ2qkenSosV5w5ZbF1I9QAAAAAgENZaqiET',
  'yz19tEvLyy3nviXKy6kfAAAAAATC2qncw6ts2CSZetz6tyLhIPUDAAAAgEBYa6nGTRU29tqlBXmWf31E5QAAAAAgENZa5c0jVJ1G',
  'SMstF38hsm5QPwAAAAAIhLWUQlH25GcyxVcTLNbOoXoAAAAAEAhrLVW3seVN2kjLLX9/W5SVUD8AAAAACIS1lJ1j2Zj3ZKrv4AbF',
  'kRiqBwAAAACBsNYqG/m6cK2rXVpSZPHHO1QOAAAAAAJhrVVev7FqwHMydbfmR8W1C9QPAAAAAAJhraV6/FNhZa1VqMi4Zrn0KyoH',
  'AAAAAIGw1ioP7aZq11em4ua/LwrzqR8AAAAABMJaytKq7Inp0mLFmf0WOxZTPQAAAAAIhLWWqs9T5Q2ba5eWqyznvkHlAAAAACAQ',
  '1l5O7mWj3pKpspj5igvxVA8AAAAAAmGtVfbwO8LBVbs0P9vyr4+pHAAAAAAEwlqr3Lelqtdj0nLLf6eL3HTqBwAAAEAtYEUVyFI9',
  '9KawsNQqVNxIUuxbLXOHegPlpAtVGXULAAAAgEBo1sqdPWQK6/qV/nSi+nX9coTiSgJ1CwAAAMBMMGQUAAAAAAiEAAAAAAACIQAA',
  'AACAQAgAAAAAIBACAAAAAGoRhVhTLvuAcqQbtQMAAAAAtRhnCAEAAACAQAgAAAAAIBACAAAAAAiEAAAAAAACIQAAAACAQAgAAAAA',
  'IBACAAAAAAiEAAAAAAACIQAAAACAQAgAAAAAIBACAAAAAAiEAAAAAAACIQAAAACAQAgAAAAAIBACAAAAAAiEAAAAAAACIQAAAACA',
  'QAgAAAAAIBACAAAAAAiEAAAAAAACIQAAAACAQAgAAAAAIBACAAAAAAiEAAAAAEAgBAAAAAAQCAEAAAAABEIAAAAAAIEQAAAAAEAg',
  'BAAAAAAQCAEAAAAABEIAAAAAAIEQAAAAAEAgBAAAAAAQCAEAAAAABEIAAAAAAIEQAAAAAEAgBAAAAAAQCAEAAAAABEIAAAAAAIEQ',
  'AAAAAEAgBAAAAAAQCAEAAAAABEIAAAAAAIEQAAAAAEAgBAAAAAAQCAEAAAAABEIAAAAAIBBSBQAAAABAIAQAAAAAEAgBAAAAAARC',
  'AAAAAACBEAAAAABAIAQAAAAAEAgBAAAAAARCAAAAAACBEAAAAABAIAQAAAAAEAgBAAAAAARCAAAAAACBEAAAAABAIAQAAAAAEAgB',
  'AAAAAARCAAAAAACBEAAAAABAIAQAAAAAEAgBAAAAAARCAAAAAACBEAAAAABAIAQAAAAAEAgBAAAAAARCAAAAACAQAgAAAAAIhAAA',
  'AAAAAiEAAAAAgEAIAAAAACAQAgAAAAAIhAAAAAAAAiEAAAAAgEAIAAAAACAQAgAAAAAIhAAAAAAAAiEAAAAAgEAIAAAAACAQAgAA',
  'AAAIhAAAAAAAAiEAAAAAgEAIAAAAACAQAgAAAAAIhAAAAAAAAiEAAAAAgEAIAAAAACAQAgAAAADkWFEF1eDs4hJ3/Ji1tbXso2lp',
  'ae1CW5eWllJRAGoBz7p1jxw7Ki3v2qnTuYRz1A8AAPc0zhBWx4ABA3SlQSFEnTp1HujSmVoCAAAAQCCshYaOGK5/gREjR1JLAAAA',
  'AAiEtY1n3bodoqL0L9OnXz8HBwfqCgAAAACBsFYZMnSohUUl9WZnZ9e3f3/qCgAAAACBsFYZVtl4UbXhhi0GAAAAAATCe4N/o0ah',
  'rVtrFR7Yv7+goECrsFPnzp6entQYAAAAAAJhLTF02DBp4dbYLfv37tUqtLS0HCK3MAAAAAAQCO9JQ4bLZLxdO3du37ZdWj6cuUYB',
  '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',
  '3LlzFQvD2rbVOkXWvoPMycb9+/fn5uRUaTvvqAnZau87fv7+srPk79llaFXv3rlLtjwoONiUe/ddb5z3YW9Wvf1x8SKZqapat2kj',
  'e9tPpVLZq3dvabns7QfNoQ0YtY8CUMtYUQV61KtfP7K9zAwZ+fn5W7ds0fWszRs3FhYWSn+Ab9GyZWCLFqdPnTL2Zld6HzBjayI3',
  '3Z+trW1yytU7Wa13Q+0v6fT09D9//132wv0OUVEdoqKKi4uPxsfHx8XFx8XHxx25cP5ClSrHqOs3WS3pkmfYtLclBo848vOXn7H9',
  '+LHjBh8DHb9Xau+G5JxADcrIyIg7ckR67V94RPiaVav/n+skg0jV49gPHjgQEBBQIb3bhLZuXXGIe2R7mTNmshdFm7IJyX6mmjdl',
  'iISEhMzMTOl45iZy86kYb+++643zPuzNqrc/btuyNTU1VXqLvwGDBv08Z45WYZeuXZ2cnbUKc3NyNm7YYJ5twKh9FAAC4X1kyNCh',
  'smc8ojdv1jUtmzoubomJ6TdggPSh4SNHTvv44/shSBtjtdKLN4QQn0+bHhEZGdq6texTrK2t24WHtwsPv/XlnZt7ND5+7+49O7Zv',
  'P3TwoCGHO8ZbvylryTTc3eVvIZgkdw9oWWlpacXFxbJXfJlb7ZWWlBq1MqM3bZYGwnbhtwfCDlFauUt9oe/+vXtHjxlzW5KMjNDE',
  'KgsLizC5Cwhjojff3X6jbr16suVVGvZ24/p1aSCs61nXlHu32e7atbg3q97+WFZWtmLZMmlIHjhYJhDKXlu4auVK2YMBc2gDxu6j',
  'ANQmDBnVZ+hwXeNF1+h/oq4J8YYNH65QKGp9vclOZ3fn7OVWW1hYOGbUqO3bDBpq6OTk1LFTp1ffeH3FmtW7D+yfOGlSpZtqvPWb',
  'spZMw97eXrY8ryp34DTwdp21r/Yk8UxmnK3mYF3d2LQuIIw7ckQ9Y+S+PXu1nljxIrrAFi2kIzMTL148f+783X3Lug52qzRHouyl',
  'zrrWbKS922wbJ72ZlOwEoW3CwrTu8mKlVPbp28fAp98PHRQAAuH9olHjxiE6LuCe9eOPFy4l6/n33Q/yd7Zt4NVA9uqdWkZprTTG',
  'aq0sLWXLs7OyH3l49OuvTJa9EZkuPj4+b7z91q79+/r266d/SSOt38S1dBc/95LSKvxQbeCceLWv9rScOH5cOudqUFCQZix6eGSE',
  '1viFvXtuTfGSnJx89eptI9PCwyM0P0VFREZIX66q84sapfKVVrpiTBUyj9y10HpaizH2bnNunPRmWk6eOHHq5EmtQoVCMWDgbecD',
  'H+j8gPSawMSLFw8eOHB/dlAACIT3C13TyQghlEqltV6yE5OqDX9wZK2vOv03tjIGlUr198KF7duFP/3Ek6tXrtI1IapUnTp1fvn9',
  't6fHjzf9+k1fS8ama14ip6oMc5JepWMmbcz0pJPxWFW4n7vWeFEhxM7tO2T/FkK4uLo0a95c/Xe7CJlAGLM5+q6/X1236nZ1dTV8',
  'JbJ3s9C1ZiPt3WbeOOnNtMjekLD/wAG3/3eggU+8fzooALUJ1xDqNHSYUe4SMXDgwHfefEt2trdaQ3aIYGpqapugYKO+bmlp6YZ1',
  '6zasW6dQKJo1bx4WFtY6rE3rNm2aBwZaWels6gqF4oOpH509c6bSkVQ1u/67VUvGk5+fL38c6elZ6U1N1Ozs7HSNOzWTNmZKMZuj',
  'x44bp1UYHh6xd/ceIZkYprCwsOLkK9u3bXvo4VEVF4iIjFTfeEB6B8K8vDzN2UVz6zeEEO4e7obctuRWIJS7Q6Yhs6fW4N59TzRO',
  'ejONZUuXTnnvXcvbT761bdfOzc1NPVxZoVD07NlT61nl5eVLFy++nzsoAATC2i8kNKSxjinv7pCTs3OvPr3Xrl5Ti2svOTlZWujh',
  '4WFlZVVaaorL3MvLy8+cPn3m9Om/Fy4UQtja2gaHhHSIihoybGjzwEBdRzk9unQ15frvei3VuOvX5Sf/aNmqVXxcnCFraNGy5b3S',
  'xkxgx/btRUVFWjcDCGvXVghhbW0dHHLbgPY9u3ZX/Jlpx7ZtKpWq4pjSduHt5v/5Z506dXx8fLRfaNu2EjO4e3VSovzkQwHNmh+N',
  'P2rIGhwcHLwbNpSWJyYmmbL3uLcaJ71Z6o0bO7Zt69q9e8VCS0vLrt27L1+6VAgRHBriWVd7XqK9e/ZcunTpfu6gANQmDBmVp2s6',
  'mRphshsS3i3nzibINDULi5atWt6V7VGfPPluxoweXbq++PwE2UuSmgcGBrZoYcr1m1st3bmLFy7Klrfv0N7ANYTLjWa8J9qYMRQU',
  'FOzZpX1jPfXUoyGhoVpzscbGxlT8b3p6+rGjt4Uo9YQ0bcLCpC9kDhcQCiHOnjkjWx7VsaOBa4js0F727Na5hLOm7D3u6cZ5f/Zm',
  'snPD9Ozd69YfvXpJH5W9/eB91UEBIBDWcgqFYvCQIcZbf/cePVxcXWpxBaalpSUlJkrLu3brfte3bcWyZR+9/4HsQ6GtQ025fnOu',
  'pepJTkqSnSO0T79+dnZ2hqxBz4W791Abq0HSuUY9PDz8/P2ld6SIjY7R/1w/f/86deqEtmmttVh5ebn0uXdFVlbW2bMyya1zly56',
  'BjHe3rX2lC3fs3uPKXuPWtM475/ebMP69dJxxV27dlOPI+3Zs5f0xxr9w3zukw4KAIGwNmvfoUP9Bg2k5bk5OY19fBvWq2/gP98G',
  'XrIzuSmVykGDh9TuOoyNiZUWPvr4Y4bcYk4I0bZdu/4DB0rHtklZKZWBLVoMGzFiynvvLfh74XMTJlT+3b9unWy5u7u7iddvsloy',
  'jbKysn1790rLHR0dZW+HrX0037NHUHCwGbaxu0j2ZvEhoSFaue7ihQvSo09pzAtt0zo4WHvm5KPx8ampqWbyfrfEyETTBl4NRj70',
  'YKXPrVuv3sNjRkvLL5w/n6zjTpjG27vNs3HSm+lSVFS0RnI3KRdXl+CQECcnp6AQ7X5p/dq1eXl5dFAAag2uIZSh6zTF+nXrqzQZ',
  'jEqlWrF8ueyX7vCRIxbMm1eL63D50qVPPPWkVmH9Bg0mv/baZ9Om6X+uUqn8asa3AQEBQojMzMyj8fFH4+OPxh/dvWtndla2ZrFu',
  'PbpPeffdgIAAqwpzurZs1WreH3/on1RQdtoJIZmK0NjrN00tmdjG9Rtkh1e9+PLETRs3nj51StcT3d3dP6nsLdf62pO6dOnS2bNn',
  'mzVrVrEwOCQ05PYLCGPlclR8XFxaWlqdOnX+HwhDWwcFBxmSOe+Wxf8uevb556XlL0+evHbNWv1zw7z+1puae3JUtOjff6WFxt67',
  'za1x0ptVasmiRaPHjNEqjOoY5ebupnV/F6H79oP3WwcFoNbgDKEkIiuVshNMCyFWLl9e1bUtXbxEtjw8IqJ2//J3+NChuCNHZIOB',
  '9DuyIoVCMf2LL9RfhOrDkS5du7708su//Da3rudtl/Vfv3a9RcuWVrff4aNuvXrTv/hcc8s1WRMnvyJbfi7hnCnXb5paMrGVy5fL',
  'HrXb29sv/PcfXTf29Pb2/uvff339/MytjZkD6Q0hOnXq5N+o0e2BUOZcRHl5+bYtWyqW9OjVs179+tqBcPMm83mzp0+d2i25bFII',
  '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',
  'gPuZFVUA3A9KS0tnzfxu1szvqAoAdCYAAA3OEAIAAAAAgRAAAAAAQCAEAAAAANR6XENYTeEREQMHD2rbrp2fv7+To+PNmzfT09PP',
  'nj27NXbLhnXrUlNTq71mW1vbrt26RXXs2KJVSz9/fycnJ3t7+5v5+dk5ORfOnz996tS+PXu3btlSVFRU7Zdo0bJlt+7dwtq29W/U',
  'qH6DBg4ODgohcnJzs7OyEhISjh87FhsdE3fkSM3WmGfdukeOHdUqvHz5cvu27SqWBAUHDx0+LDwiolHjxs5OThUrdv3atWlpaXey',
  'DQqFonWbNj179woKCg5oFuDi4urg6FBYWJibk5uclHTyxImdO3YYUrdPjx//4cdT9S/z4cdTtZb56ccfP/7wo7vS2GQrXwgx+sGH',
  'dmzfbm6flJWVVddu3Xr37RPaurWXt7eTo2N2Tk5aauqpU6fWrFodGx1dXFysWXjbrl1NmjbRWsPkl19e9M+/1Xv1L7/5evTYsdLy',
  '9m3bXb58Wc8Tozp2XLRsqVZhSUlJi6YBhYWFep44+fXXJr/2mrR83JgxW2JiTdOkK20qzRs3yc/PV//t5+//yKOPdu7S2c/f39HR',
  'UQhxLSWlXes29+KuYQjjvSkT9PYGiuzQ/p/Fi5VKpfShd99++4/ffr8XO5O725MAAIGwNmseGDj9i88jIiMrFjq7uDi7uDRq3LhP',
  '377vffjB3F9++e7bGQUFBVVas4+Pz4SXXhzx4IP29vZaDzk5Ozs5Ozds2LBzly7jn3vu5s2by5cu/fbrb66lpBi+fgsLi+EjRz7/',
  'woTmgYHSR93d3d3d3Rs1bty7T5/Jr712/tz5b7/6asXy5UatTEsLS83fvr6+U6d92rNXLz0V++vPP38/Y2ZVK1YIoVQqR40ePeGl',
  'F319fbUecnR0dHR0bODVILJD+yeefiovL2/BvHlzfph9h+HTzBubeX5SlpaWo0aPnvzaq/UbNKhY7uHh4eHh0TwwcOiwYclJSe+8',
  '/XalSanaojdtlg2EHTpGLf53kb5A2KmjbMNrFx6+c8cOfU+MknliQUHB7p27zK1JW1hYvPLaqy9NnGgllxzuz12jeozd21dJk6ZN',
  '5v7xh2wa/OnHHyumwXulMzGHngQA7iEMGa2afgMGrN24QesoRIu9vf1LL7+8dOXKevXrG/7tNfm113bs3TPuscekxweyLzF23Lhd',
  '+/YafjfkJk2brFm/fsb338mmQdnlZ835ceGif11cXYwYMyxvtcCIyMi1mzZqHRZI3/XESZOWrljhWbdulV4lpHXo5i1bPvvyC+mh',
  's5Sjo+NzEybs3Ld31OiHa2VjM9tPyrNu3b8XL/ri66+0juG0+Pr5zV+48NnnnzfSO92xfXvF8wYa7TtE6X9iVMeOsuXtozroeZa1',
  'tXWbtmHS8p07dug5L3RXmrRCofjuh1mvvPrqXU+DZrVrVH1XMnpvXyUeHh7zFy50dXWVPrR29ZpPPpp6z3UmZtKTAACBsHZ6oHPn',
  'H3/+ydbW1qAQEhqydMVyJ2dnQ77v/12yZPLrr1lZVe2ErY2NzYcfT/38qy8VCoX+JduEha1ety6kdWhV33LnLl1WrFlT1QBWhfZn',
  'aSmEaB4Y+OeC+W5ubgamu6UrlqsHqhli5EMPrVq7tmlA0yptmKOj49czZnwzc6alpWVtamxm+0l5eXmtXLtGV6aSeu/DD2TP4925',
  'mzdv7tklc2quQ0d9gdDOzq5NWJjsQx2i9L2psHZtbWxspOUxm6PNrUk/PX780OHDa2s/bBom6O2rxNbW9o8F8339/KQPHTxwYOIL',
  'L5SXl99bnYn59CQAQCCshdzdPb7/cXaVvsX9GzX6Zsa3+pexUip/nz9P/zkE/caOG6f/l+MGXg3+/GuBs0s1T/QFBAT8PPdXI50T',
  'sLS0VCqVs3+aU6UjtsZNmnz+9VeGLDl67Nhvv5tZ1WMvjYceHjX7p59q9gjsLjY2s/2kHBwcFi5aZMjJroo+mT5Nes1PjYiOlglj',
  'vr6+3t7eup4SHhGh1LGPtAlroye9ROmIizHRm82qSbu6uk5+/bXa2g+bhgl6+6p9/VtYfD/7B9kfMi5euPDEuEeNdO2i8ToTc+tJ',
  'AIBAWNu8+sbrderU0Sqs9NfTfgMG6B/X9OJLL3Xs1En/SsrKyvQv8Pa77wQEBOh69KOPP3Z3d7+TlwiPiHh+wgSjHBlYWDz1zDPS',
  'UayVVuyQoUNbt2mjf5nwiIjpn3+m/9i30rodMGig9Di4rKy0uALZJ5aW3rZMcXFxaUnp3W1sZvtJfTJ9eqXnu1QqlVaJjY3NjO+/',
  'd3VzrfE3q+vsXPsonScJ9ezF1tbWYW3b6npUNh6cOH485WqKKZt0pYaOGO7k5FTpYrVy16ipN2WC3r5K3v/ow34DBkjL09PTHxk9',
  'JjMz857rTMytJwEAAmFto/kiT05Ofm/KlE7tO/g39GnU0CcqPOKdt966cuWKric+94LOKOXj4zPxlUmyD126dGnqBx/26NK1sY+v',
  'n5d3Uz//AX36/jxnTklJiewR54SXXpJdT8OGDfv27y/7UHJS0nvvvNM5qqO/d0M/L++WzZqPHfXwhnXrZBee8OILxriY0MbW9tkJ',
  'z1ezYvVmVBsbm5k/zNJ1YnPNqtVjRz3csllzPy/vxj6+/Xv3njXzu7y8PNmFX37lFa3Rtr/P/a2xj6/mX25OjsyhyUdTKy7T2Md3',
  '+qef3sXGZrafVLvw8AdHPaTr0VUrVz4yekzrVkHqJjq4/4Bff/5Zc+KiTViYh4dHjb/Z5KSkhIQEaXkH3YFQdkaZ/z9Rx3BTpVIp',
  'mxVj5E5RGrVJV+qtKVMMWaxW7ho18qZM0NtXyRNPPSl7srGwsPCJcY8mJSYa78vUSJ2JGfYkAEAgrJ0W/fNv146dfp/7W+LFi6Ul',
  'JaWlpcnJyX/+/kePzl2kM26rdeveXdeAsUefeMLa2lrXq/w8Z86Z06fVP0gXFhbGx8VN/eDD4YOH3Lx5U/qUvv36yg6j6tq9u4WF',
  'zKe8dvWabg90/v3XuRfOny8tLRVC5GRnb9u69eknnnz37belyzs5Ow8YOKjmjwxsbDw9PatXsT1799IzkPX5F16QHThUUlLy5KOP',
  'PffMM9u2bs3JzhZCFBcXH40/+tm0aT06d7lw/rzMTmJh8en06fd6YzPbT+rtd96RLc/Ly3tk9JgJ45/dGhublpZWXl6ek519+NCh',
  'D997v2+PnhcvXDBq5cds3iwXCOUH+zk6OgaHhOgLhDompAlrGyb7eUVv2mxuTVpzWjInO/uH774fNmhwcGCLxj6+HSPbPzJ6zLw/',
  '/rxvdw0DmaC3N1yv3r0//PhjablKpXppwguHDx0yalUYqTMxz54EAAiEtc2G9etfnTRJdshQXl7e+Keelr1NmVKpbB0mP8olNydn',
  '7+49Wr83r1yx4tVJk3RdvHHk8OGZ334rG9gCmjWTlsuOn8nOyp700ku6XuKP336f/f2siiX5+fkHDxyQDZZ3sWJtbW1DdByF29jY',
  'PDX+GdnDnZdfeHHTxo2yz7py5cqYh0bJzu3eJizM8FkKzLOxmecn1axZs8gO7WU/qQnPPrs1Vn5G+ISEBKMOaRM6Ro36+fs38JKZ',
  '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',
  'ydWjjhCirLT00oUEagO0XqCinKyMstJSIYSFhUXPwQ8+0HtgTmaG0sbGxdVdc5uTgztjtW7mAQAgEAL3jOOH9h0/tI96AK0XkCov',
  'L1/655yRjz/fwMdfCGFja+fZwLviw0f27dy+YRUVBQAEQgAAUAvdzMudP/urpi2CQ8KjPDzrObq4lqtUeTnZyRfOHju492ryRaoI',
  'AGoxZhkFAAAAgPsUs4wCAAAAAIEQAAAAAEAgBAAAAAAQCAEAAAAABEIAAAAAAIEQAAAAAEAgBAAAAAAQCAEAAAAABEIAAAAAAIEQ',
  'AAAAAEAgBAAAAAAQCAEAAAAABEIAAAAAAIEQAAAAAEAgBAAAAAAQCAEAAAAABEIAAAAAAIEQAAAAAEAgBAAAAAAQCAEAAAAABEIA',
  'AAAAAIEQAAAAAEAgBAAAAAAQCAEAAACAQAgAAAAAIBACAAAAAAiEAAAAAAACIQAAAACAQAgAAAAAIBACAAAAAAiEAAAAAAACIQAA',
  'AACAQAgAAAAAIBACAAAAAAiEAAAAAAACIQAAAACAQAgAAAAAIBACAAAAAAiEAAAAAAACIQAAAACAQAgAAAAAIBACAAAAAAiEAAAA',
  'AAACIQAAAACAQAgAAAAAIBACAAAAAAiEAAAAAEAgpAoAAAAAgEAIAAAAACAQAgAAAAAIhAAAAAAAAiEAAAAAgEAIAAAAACAQAgAA',
  'AAAIhAAAAAAAAiEAAAAAgEAIAAAAACAQAgAAAAAIhAAAAAAAAiEAAAAAgEAIAAAAACAQAgAAAAAIhAAAAAAAAiEAAAAAgEAIAAAA',
  'ACAQAgAAAAAIhAAAAAAAAiEAAAAAgEAIAAAAACAQAgAAAAAIhAAAAABAIAQAAAAAEAgBAAAAAARCAAAAAACBEAAAAABAIAQAAAAA',
  'EAgBAAAAAARCAAAAAACBEAAAAABAIAQAAAAAEAgBAAAAAARCAAAAAACBEAAAAABAIAQAAAAAEAgBAAAAAARCAAAAAACBEAAAAABA',
  'IAQAAAAAEAgBAAAAAARCAAAAAACBEAAAAABAIAQAAAAAEAgBAAAAAARCAAAAACAQAgAAAADuS1ZUgYa1tc0rH38rLS9Xqb54+0X1',
  '349NfKu0pOTi2VORXXpeTjy/csGvfUeObdIiOPn82TX//FFUWKB5VkDLkMiuvet6NSxXqW5cvbxve/S5k0crrtbG1i6qR79mrUKd',
  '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',
].join(''), 'base64');
const APPLE_TOUCH_PNG = Buffer.from([
  'iVBORw0KGgoAAAANSUhEUgAAALQAAAC0CAIAAACyr5FlAAACk0lEQVR42u3cTU7DMBSFUduiEkPYG8tkb2RYKROmKInaOD/U8Tvf',
  'BkDt0X3poM3p/G7vH0lHN96Hs/9EBgKUf8LBRE9KMhOUnIUDi46JFDI6bucblLEwIUcuBxlBJiRjYUIOWA4yok1IIYOPXTjIiOmj',
  'kMHHRhxkRPZRyOCjGgcZfBSvjupwmA3jsYyDDD6cFVWeFbNhPJZxkMGHs6LKs2I2NGFgObT6gVSa4nBTNL8slkPOirbhcFO0eFks',
  'h5wVwaEDyx44ZDkEh+AQHIJDcAgOwSE4BIcEh1b31tR/M37/BH8/bl+flkPOiuAQHIJDgkNwCA7BITgEh+AQHIJDcAgOCQ7BITgE',
  'h+AQHLpSfvZp2gu/HtHU9xIsBxlwkAEHGXCQAQcZcJABBxkXkxEaBxlwkAEHGXCQAQcZcJABBxkXfdEKGWTExUEGHGTAQQYcZMBB',
  'BhxkwEFGZy9mIYOM/nGQAQcZcJABBxlwkAEHGXCQkWJUyCCjHxxkwEEGHGTAQQYcZMBBBhxkpNgVMsi4Hg4y4CADDjLgIKOn2vrt',
  '8xfKaKSmgPodUsEhOASH4BAcgkNwCA7BITgkOASH4BAcgkNwCA7BITgEhwSH4NCO2vreiiyH4BAcgkNwSHAIDsEhOASH2sAx3gev',
  'guaN98FyyFkRHDoYh8cOzR84LIecFe3B4bJoclMsh5wV7cThsmjCwHJo3VkxHmbj0TMHH2Q4K9r0acV4mI1Hy8EHGc6KKs+K8TAb',
  'z5eDj8gynp8VPsLKWPXMwUdMGWsfSPkIKKPi0wof0WTUfZTlI5SMlFLe8Af8jFj3LKqXw4SEkrFxOUxI9yy2L4cJiSBj73KYkF5Z',
  'HImDkp5MnIWDkg5MnI4DlIuC+NsvN6oYo6VOScMAAAAASUVORK5CYII=',
].join(''), 'base64');;

const PAGES = [
  ['/how-it-works', 'How it works'],
  ['/privacy', 'Privacy'],
  ['/download', 'Download'],
  ['/security', 'Security'],
  ['/verify', 'Verify contacts'],
  ['/features', 'Features'],
  ['/self-host', 'Self-host'],
  ['/devices', 'Devices'],
  ['/backup', 'Backup'],
  ['/about', 'About'],
];

const nav = (here) =>
  `<nav><a class="mark" href="/" aria-label="Z home">Z</a>` +
  PAGES.slice(0, 6)
    .map(
      ([href, label]) =>
        `<a href="${href}"${here === href ? ' aria-current="page"' : ''}>${label}</a>`
    )
    .join('') +
  `</nav>`;

// Companies Act disclosure, on every page. The office is the registered
// office, written exactly as registered — no county. ICO_REGISTRATION is
// the spot for an ICO registration number: it stays empty until one is
// issued, and the footer prints it only then. Do not invent one. The
// copyright year is written out, as the privacy policy's effective date is.
const COMPANY_NUMBER = '15477675';
const REGISTERED_OFFICE = '128 City Road, London, EC1V 2NX';
const ICO_REGISTRATION = '';
const COPYRIGHT_YEAR = 2026;

const footer = () => {
  const ico = ICO_REGISTRATION ? ` ICO registration: ${ICO_REGISTRATION}.` : '';
  return `<footer><div class="cols">` +
    PAGES.map(([href, label]) => `<a href="${href}">${label}</a>`).join('') +
    `</div><p class="muted">Z is made by Secured Cyber Solutions Limited in London. ` +
    `<a href="${REPO}">Source on GitHub</a> · relay status <a href="/health">/health</a></p>` +
    `<p class="muted">Secured Cyber Solutions Limited, registered in England and Wales, company number ${COMPANY_NUMBER}. Registered office: ${REGISTERED_OFFICE}.${ico}</p>` +
    `<p class="muted">© ${COPYRIGHT_YEAR} Secured Cyber Solutions Limited</p></footer>`;
};

// The apex 301s to www (render.ha.yaml). Canonical and Open Graph must name
// the URL that answers 200, or search results keep the redirect.
const ORIGIN = 'https://www.zmessengers.com';

const canonicalUrl = (path) => `${ORIGIN}${path === '/' ? '/' : path}`;

// The home headline, restated as the share card's alt text. Same words, so a
// preview cannot claim something the page does not.
const SHARE_ALT = 'Z. A messenger whose server has nothing worth taking.';

const page = (path, title, description, body) => `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="${description}">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="alternate icon" href="/favicon.ico" sizes="16x16 32x32 48x48">
<link rel="apple-touch-icon" href="/apple-touch-icon.png" sizes="180x180" type="image/png">
<meta name="theme-color" media="(prefers-color-scheme: dark)" content="#050810">
<meta name="theme-color" media="(prefers-color-scheme: light)" content="#F3F7FB">
<link rel="canonical" href="${canonicalUrl(path)}">
<meta property="og:title" content="${title}">
<meta property="og:description" content="${description}">
<meta property="og:type" content="website">
<meta property="og:url" content="${canonicalUrl(path)}">
<meta property="og:image" content="${ORIGIN}/og.png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="${SHARE_ALT}">
<meta property="og:site_name" content="Z">
<meta property="og:locale" content="en_GB">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="${title}">
<meta name="twitter:description" content="${description}">
<meta name="twitter:image" content="${ORIGIN}/og.png">
<meta name="twitter:image:alt" content="${SHARE_ALT}">
<title>${title}</title>
<style>${STYLE}</style>
</head>
<body><div class="wrap"><a class="skip" href="#content">Skip to content</a>${nav(path)}<main id="content">${body}</main>${footer()}</div></body>
</html>`;

// ---------------------------------------------------------------------------

const LANDING_HTML = page(
  '/',
  'Z — zero-trust messenger',
  'Zero-trust end-to-end encrypted messenger. No accounts, no phone number, no server storage.',
  `
  <h1>A messenger whose server has nothing worth taking.</h1>
  <p class="lead">Z has no accounts, no phone numbers and no server-side
  storage. Here is everything our relay holds while a message of yours is in
  flight — the whole record, not a summary of it.</p>

  <div class="frame">{ <span class="k">"t"</span>: <span class="v">"msg"</span>,
  <span class="k">"id"</span>: <span class="v">"01JB7QM4XK2VZP"</span>,
  <span class="k">"payload"</span>: <span class="v">"zs1.kR9mQx…"</span>,
  <span class="k">"ts"</span>: <span class="v">1757538142</span> }<br>
  <span class="gone">no "from" field</span></div>
  <p class="caption">An identifier, a padded blob it cannot read, a timestamp —
  held in memory, deleted on delivery. There is no sender field because the
  relay is never told who sent it, and no account to attach it to.</p>

  <div class="btns">
    <a class="btn" href="/download">Get Z</a>
    <a class="btn alt" href="/how-it-works">See how it works</a>
  </div>
  <p class="muted">On <a href="${PLAY}">Google Play</a>, and as a direct
  download for Android, Windows, macOS and Linux. Every release ships SHA-256
  checksums so you can verify what you downloaded.</p>

  <h2>What makes Z different</h2>
  <div class="grid two">
    <div class="card"><h3>The server knows nothing</h3>
    <p>The relay holds ciphertext addressed to opaque mailbox IDs, in RAM, until
    delivery. It is never told who sent a message, never writes to disk, and
    keeps no account list — because none exists. A full copy of the server
    reveals no messages and no names.</p></div>

    <div class="card"><h3>Verifiable, not just promised</h3>
    <p>The protocol is published in full, pinned by test vectors that three
    independent implementations re-derive on every change. That is the
    vectors, not the installers. Reproducible Android builds — rebuilding
    the universal release APK byte for byte — are the only ones measured.
    The desktop builds have not been, and there is no iOS build.</p></div>

    <div class="card"><h3>Post-quantum after the first round trip</h3>
    <p>From a conversation's first round trip, every message key mixes in an
    ML-KEM-768 secret, so the messages after it, captured today, stay closed to
    a future quantum computer. The opening exchange and a few other steps —
    adding a contact, linking a device — are still classical, and the threat
    model lists them. Identities carry an ML-DSA-65 key beside the classical
    one.</p></div>

    <div class="card"><h3>Your devices, one identity</h3>
    <p>Link a laptop to your phone by comparing a short code. Both send and
    receive, and later messages are mirrored end-to-end encrypted. A newly
    linked device starts with recent text, not every attachment, and a lost
    device can be revoked — your contacts stop trusting it once they receive
    the new list.</p></div>
  </div>

  <h2>What we don't collect</h2>
  <ul>
    <li class="no">No phone number, no email address, no username required, and no sign-up. A public handle (a name like @alex.42) is optional: from version 4.11.0 you can choose to claim one; Z never asks for one, and nobody needs it to add you.</li>
    <li class="no">No contact list stored on our servers, and no access to your address book — though the transparency log learns which groups of accounts your app checks, and, if you look up a handle, the handle log learns which group of handles (<a href="/privacy">privacy policy</a>).</li>
    <li class="no">No analytics, no advertising SDKs, no crash reporting.</li>
    <li class="yes">Only ciphertext, briefly, in memory. <a href="/privacy">Privacy policy</a>
    · <a href="${REPO}/blob/main/docs/DATA_MAP.md">the published data map</a>.</li>
  </ul>

  <h2>Run it yourself</h2>
  <p>This page is served by the Z relay itself. Personal self-hosting is
  expressly permitted: <code>docker compose up</code> in the repository's
  <code>server/</code> directory, then point the app at your own address.
  <a href="/self-host">How to self-host</a>.</p>
`
);

const HOW_IT_WORKS_HTML = page(
  '/how-it-works',
  'How Z works — keys, ratchets and a relay that knows nothing',
  'Keys are made on your device. The relay only moves sealed envelopes it cannot read and cannot attribute.',
  `
  <h1>How it works</h1>
  <p class="lead">Z has no accounts, so there is nothing to log into and nothing
  for a server to hold. Everything below happens on the two devices in a
  conversation; the relay is a dumb, forgetful post box in between.</p>

  <h2>Your identity is a key pair, not a record</h2>
  <p>When you first open Z it generates two key pairs on the device: one for
  signing, one for key agreement. They are written into an encrypted vault
  whose key lives in your operating system's keystore. Nothing is registered
  anywhere. Your address on the relay is a <b>hash</b> of your public key — a
  mailbox ID, not a name, not a number.</p>

  <h2>Adding a contact</h2>
  <ol class="steps">
    <li>You share a contact code — a QR code or a short string — in person or
    over any channel you like.</li>
    <li>Their app checks the signature inside the code, which proves the two
    keys in it belong together.</li>
    <li>The first message establishes a shared secret using an X3DH-style
    handshake. Inside the conversation that follows, the two devices agree an
    ML-KEM-768 post-quantum secret and mix it into every message key from then
    on, so recorded traffic after that first round trip stays safe against a
    future quantum computer.</li>
    <li>From then on every message advances a <b>double ratchet</b>: keys move
    forward constantly, so a key compromised today unlocks neither yesterday's
    messages nor tomorrow's.</li>
  </ol>

  <h2>What the relay sees</h2>
  <div class="card">
  <p>Each envelope arrives <b>sealed</b>: an anonymous outer layer addressed to
  the recipient's mailbox, with the sender's identity inside the encrypted
  payload. The relay is not told who sent it. Envelopes are padded to fixed
  size buckets, so their length says little about their contents. Queued mail
  is held in memory only, dropped the moment the recipient confirms it, and
  expires within 72 hours regardless.</p>
  <p class="muted">The relay never writes to disk — its code is tested to
  contain no disk-write calls. Queued mail lives in memory: the relay's own,
  or, where a deployment runs more than one copy behind one address, a shared
  store the host also keeps in memory with saving switched off. Restarting
  that memory erases everything it held.</p>
  </div>

  <h2>Groups, files and voice notes</h2>
  <p>A group has no group key. Each message is encrypted separately to each
  member over the same one-to-one sessions, so group traffic inherits the same
  forward secrecy and each envelope is indistinguishable from direct traffic
  at the relay. The <em>burst</em> of them is not: every member's mailbox
  receives its copy within a fraction of a second, every time, and a relay
  that keeps timestamps can work out which mailboxes belong together — we
  measured it, and the threat model says so (R18). Files and voice notes are
  encrypted once under a random per-file key that travels inside the
  conversation, then relayed as fixed-size chunks. The largest file Z sends
  is 24 MiB.</p>

  <h2>What this does not protect against</h2>
  <p>A compromised device. If someone controls your phone, encryption in
  transit is beside the point — they can read what you can read. Disappearing
  messages and the encrypted vault protect a lost or seized device, not one
  running someone else's software. Timing. The relay is never told who sent an
  envelope, but it sees when each mailbox is busy, and mailboxes that are
  always busy together — a group's members, one person's phone and laptop —
  are groupable from that alone. We state the limits plainly on the
  <a href="/security">security page</a>.</p>
`
);

const FEATURES_HTML = page(
  '/features',
  'Z features — voice notes, files, groups and disappearing messages',
  'Voice notes, files and groups of up to 128. Disappearing messages, replies, reactions and search — all end-to-end encrypted.',
  `
  <h1>Features</h1>
  <p class="lead">Everything here is end-to-end encrypted, including the parts
  most messengers treat as metadata.</p>

  <div class="grid two">
    <div class="card"><h3>Messages</h3>
    <p>Text, replies that quote from your own copy, emoji reactions, editing
    with an honest "edited" marker, delete for everyone, and forwarding.</p></div>

    <div class="card"><h3>Voice notes</h3>
    <p>Record and play voice messages. Audio is captured and played back in
    memory — plaintext audio never touches your disk.</p></div>

    <div class="card"><h3>Files, photos and video</h3>
    <p>Attachments are encrypted under a per-file key and streamed in uniform
    chunks, in direct chats and in groups. A received video plays inline on
    Android and macOS. On Windows and Linux it stays a file card with Save.
    Taking a photo or a video with the camera, or picking one from the
    gallery, is Android only. A file to one person is not limited this way.
    The largest file Z sends is 24 MiB.</p></div>

    <div class="card"><h3>Groups</h3>
    <p>Text, attachments and voice notes. No group key to leak: every message
    is encrypted separately to each member. A group holds at most 128 people,
    you included. There is no broadcast channel.</p>
    <p>A file to a group is a separate copy for each member and for each of
    your other devices, about 2.4 times the file per copy. Z does not send it
    when those copies come to more than 256 MB together — all the public
    relay holds for everyone at once. A 24 MiB file, the largest Z sends, can
    go to four recipients, your own devices counted, and a 1 MiB photo to 91.
    That cap is one send: copies still waiting for people who are offline can
    fill the relay even when the file itself was inside it.</p></div>

    <div class="card"><h3>Disappearing messages</h3>
    <p>Set a timer per conversation. Messages are deleted on both sides when it
    expires — a convenience against a lost device, not against a compromised
    one.</p></div>

    <div class="card"><h3>Search and jump</h3>
    <p>Search your history locally. Cells stay sealed on disk and are decrypted
    only in memory; a hit opens the chat at the matched message.</p></div>

    <div class="card"><h3>App lock</h3>
    <p>Require a fingerprint, face or your device PIN to open Z, and again after
    a chosen time in the background, on Android, macOS and Windows. Linux
    builds do not offer it. On Android the key is bound to the hardware
    keystore.</p></div>

    <div class="card"><h3>Light and dark</h3>
    <p>Follows your system, or pick one. Every text and background pair in both
    palettes clears WCAG AA contrast, checked automatically.</p></div>
  </div>

  <h2>And the parts you can check</h2>
  <ul>
    <li><a href="/devices">Multiple devices</a> on one identity, with revocation.</li>
    <li><a href="/backup">Encrypted backup</a> to a file only your recovery code opens.</li>
    <li><a href="/verify">Safety numbers</a> to catch a key substitution yourself.</li>
    <li><a href="/self-host">Self-hosting</a> the relay on your own hardware.</li>
  </ul>
`
);

const DOWNLOAD_HTML = page(
  '/download',
  'Download Z — free, no account needed',
  'Free, no account needed. Android, Windows, macOS and Linux, with SHA-256 checksums for every build.',
  `
  <h1>Download</h1>
  <p class="lead">Free, and there is no account to create. Install it, and you
  are ready to message in seconds.</p>

  <div class="btns">
    <a class="btn" href="${PLAY}">Android — Google Play</a>
    <a class="btn alt" href="${RELEASES}">Android (APK)</a>
    <a class="btn alt" href="${RELEASES}">Windows</a>
    <a class="btn alt" href="${RELEASES}">macOS</a>
    <a class="btn alt" href="${RELEASES}">Linux</a>
  </div>
  <p class="muted">Android 7.0 or newer. Play keeps you updated automatically;
  the APK is there if you would rather not use Play. It is built from the same
  source, but it is not the same file: Google re-signs the Play copy, so neither
  installs over the other — to switch, make a backup, uninstall, install the
  other and restore. Play can also be several versions behind the APK.
  Windows, macOS and Linux builds are unsigned, so your system may warn on
  first run. There is no iOS build.</p>

  <h2>Verify what you downloaded</h2>
  <p>Every release publishes <code>SHA256SUMS.txt</code> alongside the files.
  Checking takes one command and proves the file you have is the file that was
  built:</p>
  <pre><code>sha256sum -c SHA256SUMS.txt --ignore-missing</code></pre>
  <p class="muted">On macOS use <code>shasum -a 256</code>; on Windows,
  <code>Get-FileHash</code> in PowerShell. The checksums cover every file in
  the release. They are not a reproducible-build claim.</p>
  <p>The SHA-256 fingerprints of the Android signing certificates — the upload
  key for the APK on the releases page, and the keys Google uses for the Play
  copy — are in
  <a href="${REPO}/blob/main/SECURITY.md">SECURITY.md</a> on the main branch.</p>

  <h2>Google Play</h2>
  <p>Z is on Google Play as
  <a href="${PLAY}">Z Messenger</a>. The Play build comes from the same source
  but is not the APK above: Google re-signs it with the key it holds (Play App
  Signing) and serves its own split of it, so it cannot be checked against the
  published checksums. The universal Android release APK can be rebuilt from
  the source and compared. That measurement is
  <a href="${REPO}/blob/main/docs/REPRODUCIBLE_BUILDS.md">reproducible Android builds</a>
  only. The desktop builds have not been measured, and there is no iOS build.</p>
  <p class="muted">Google Play and the Google Play logo are trademarks of
  Google LLC.</p>

  <h2>Or build it yourself</h2>
  <p>The source is published and the protocol is fully specified, so you can
  build from the <a href="${REPO}">repository</a> rather than trusting a binary
  at all. Personal self-hosting of the relay is expressly permitted; see
  <a href="/self-host">self-hosting</a>.</p>
`
);

const SECURITY_HTML = page(
  '/security',
  'Z security design — the published threat model',
  'Read the published threat model, including what Z cannot do. The protocol is specified and pinned by test vectors.',
  `
  <h1>Security design</h1>
  <p class="lead">A security claim you cannot check is marketing. The protocol
  is published in full, the test vectors are in the repository, and the
  threat model states the limits as plainly as the strengths.</p>

  <h2>What Z is designed to withstand</h2>
  <ul>
    <li class="yes">A hostile or seized relay: it holds only ciphertext, in RAM,
    addressed to hashes — and with sealed sender it is not told who sent
    what.</li>
    <li class="yes">Recorded messages decrypted later, including by a quantum
    computer: from a conversation's first round trip, every message key mixes
    in an ML-KEM-768 secret. The opening exchange, contact requests, the invite
    ceremony and linking a device are classical; the threat model lists
    them.</li>
    <li class="yes">A stolen key: the double ratchet moves keys forward
    constantly, so a compromise reaches neither past nor future messages.</li>
    <li class="yes">A substituted key: safety numbers let two people detect it
    themselves, and device-list changes are gossiped between contacts so a
    silently added device is visible.</li>
    <li class="yes">A lost device: the vault is encrypted, optionally behind
    biometrics or a passphrase, and can be wiped.</li>
  </ul>

  <h2>What it cannot do</h2>
  <div class="note">
  <p>These are real limits, not hypotheticals, and they are in the published
  threat model rather than buried:</p>
  <ul>
    <li class="no"><b>A compromised device defeats everything.</b> Disappearing
    messages and local encryption protect a lost phone, not one running an
    attacker's software.</li>
    <li class="no"><b>The relay sees transient metadata.</b> IP addresses,
    timing and padded sizes pass through memory. Z does not record or analyse
    them, and nothing is stored to hand over — but a network observer still
    sees that a device is talking to a relay.</li>
    <li class="no"><b>Trust starts out of band.</b> If a contact code is
    swapped before it reaches you, you verified the wrong person. That is what
    <a href="/verify">safety numbers</a> exist to catch.</li>
    <li class="no"><b>The transparency log's witness is new, and the app
    watches it only in Settings.</b> Device-list changes are published to a public,
    append-only key-transparency log; the app pins the log's key and, from the
    release that carries it, the key of a witness somebody outside the project
    runs, which checks the log and co-signs what it has verified. The app
    reaches that witness through our own domain. When the witness goes quiet
    (no answer, or only a record a day old) the app says so in Settings, not
    on the home screen, so on that path a reader who never opens Settings is
    still trusting us not to show the
    log selectively. <a href="/verify">Safety numbers</a> and contact gossip
    catch a swapped key regardless.</li>
    <li class="no"><b>Group membership is asserted by the group's admin</b>
    over their authenticated channel — there is no cryptographic group
    state.</li>
    <li class="no"><b>The transparency log learns which groups of accounts you
    check.</b> Checking a contact's device list means asking the log about
    them. The app asks for groups of 32 to 64 accounts at a time, among decoy
    groups it keeps, and never for anyone by name — so whoever runs it, us for
    the built-in log, learns which groups you ask about, not who your contacts
    are; versions before 4.1.0 asked by name. It is on by default;
    Developer mode in Settings turns it off.</li>
    <li class="no"><b>Cloudflare sits in front of this service.</b> It
    terminates the encrypted connection to the relay and the log, so it sees
    connection metadata — your IP address, the mailbox IDs you use and send to,
    and which groups of accounts you ask the log about — though never message
    contents.</li>
  </ul>
  </div>

  <h2>How the claims are checked</h2>
  <p>The wire protocol is frozen and specified byte by byte, and pinned by
  known-answer test vectors. Those vectors are reproduced on every change by
  three independent implementations: the app's own, a clean-room implementation
  written from the specification alone that shares no code with it, and
  reference implementations of the post-quantum primitives. If any of them
  disagrees, the build fails. That check is the vectors. Reproducible Android
  builds, measured byte for byte, are the universal release APK only. The
  desktop builds have not been measured, and there is no iOS build.</p>

  <h2>Independent audit</h2>
  <p>Z has <b>not yet</b> had an external security audit. The scope brief and
  the threat model are published so that one can start from a clear statement
  of what is claimed. We would rather say this plainly than imply an assurance
  that does not exist.</p>

  <div class="btns">
    <a class="btn alt" href="${REPO}/blob/main/docs/THREAT_MODEL.md">Threat model</a>
    <a class="btn alt" href="${REPO}/blob/main/docs/PROTOCOL.md">Protocol spec</a>
    <a class="btn alt" href="${REPO}/blob/main/docs/AUDIT_SCOPE.md">Audit scope</a>
  </div>
`
);

const VERIFY_HTML = page(
  '/verify',
  'Verify your contacts — compare safety numbers',
  'Compare safety numbers to catch a key swap yourself. It takes a few seconds and needs no trust in us.',
  `
  <h1>Verify your contacts</h1>
  <p class="lead">Encryption protects a conversation with whoever holds the
  keys. Verifying is how you confirm that whoever holds them is the person you
  think it is — without trusting us, the relay, or the network.</p>

  <h2>How to compare</h2>
  <ol class="steps">
    <li>Open the conversation, then the contact's name.</li>
    <li>You will each see a <b>safety number</b>: sixty digits derived from
    both identities. It is the same on both devices, in the same order.</li>
    <li>Compare it in person, or over a channel you already trust — read it
    aloud, or scan the QR code, which does the comparison for you.</li>
    <li>Mark them verified. Z remembers, and tells you if it ever changes.</li>
  </ol>

  <h2>What it means when the number changes</h2>
  <p>It means the keys behind the conversation changed. There are innocent
  reasons — a reinstall, a restored backup, a new identity after a lost phone —
  and one that is not: someone substituting their key for your contact's.
  Z cannot tell these apart, which is exactly why it shows you rather than
  deciding for you. Ask them, over a different channel, before continuing.</p>

  <div class="note">
  <p><b>The number is tied to the person, not the device.</b> Linking a laptop
  to your account does not change it, so a change is always worth a question.
  Once a contact's post-quantum identity has arrived and been checked, the
  number covers that too — it never claims more than has actually been
  verified.</p>
  </div>

  <h2>Device changes are visible too</h2>
  <p>Your app tells your contacts which devices belong to you, signed by your
  account key, and their apps compare what they are told against what they hear
  from your other devices. A device added without your knowledge does not stay
  quiet — see <a href="/devices">devices</a>.</p>
`
);

const DEVICES_HTML = page(
  '/devices',
  'Z on multiple devices — phone and desktop, one identity',
  'Phone and desktop on one identity, still end-to-end encrypted, with revocation your contacts respect.',
  `
  <h1>Multiple devices</h1>
  <p class="lead">Use Z on your phone and your desktop at the same time, on one
  identity, with no server-side account to make it work.</p>

  <h2>Linking a device</h2>
  <ol class="steps">
    <li>On the new device, choose to link to an existing one.</li>
    <li>Scan the QR code shown, or type the pairing code.</li>
    <li>Compare the eight digits that appear on both screens, then confirm. That
    comparison is what stops a machine in the middle.</li>
    <li>The new device receives your account identity and your contacts over
    that verified channel, plus recent history so it does not start empty.</li>
  </ol>

  <h2>How it stays end-to-end encrypted</h2>
  <p>Each device has its own keys and its own session with each of your
  contacts' devices — there is no shared key copied around, and the relay learns
  nothing about which mailboxes belong to the same person. Messages you send
  and receive are mirrored to your own devices over those same encrypted
  sessions.</p>

  <h2>Your contacts always see one identity</h2>
  <p>The <a href="/verify">safety number</a> is anchored to your account rather
  than to whichever device is in your hand, so linking a laptop does not make
  you look like a different person, and a genuine key substitution still stands
  out.</p>

  <h2>Removing a device</h2>
  <p>Remove a lost or retired device and your app publishes a new signed device
  list. Your contacts stop sending to it as soon as they receive that, and their
  apps flag a device that tries to speak for you afterwards. Removals are
  distributed so that a device cannot suppress the notice of its own
  removal.</p>
`
);

const BACKUP_HTML = page(
  '/backup',
  'Encrypted backup — your history, your recovery code',
  'Your history, your recovery code. We cannot restore it for you, because we never hold it.',
  `
  <h1>Encrypted backup</h1>
  <p class="lead">Back your history up to a single encrypted file, and restore
  it on a new device. The file is protected by a recovery code that only you
  ever see.</p>

  <h2>How it works</h2>
  <ul>
    <li>Z writes a <code>.zbk</code> archive: your messages, attachments,
    contacts and identity, encrypted with a key derived from a 25-character
    recovery code using Argon2id.</li>
    <li>The code is shown once, and you type it back before the archive is
    written — the last moment a mis-copied code can be fixed.</li>
    <li>The archive streams, so a large history never has to fit in memory, and
    a truncated or altered file fails outright rather than restoring a quietly
    incomplete history.</li>
    <li>You choose where it goes. Z does not upload it anywhere.</li>
  </ul>

  <div class="note">
  <p><b>Lose the code and the archive is gone.</b> There is no copy, no reset
  link and no support route, because there is no account and no server-side
  storage to hold one. That is the trade that makes the backup safe to keep
  anywhere — treat the code like a key, not a password.</p>
  </div>

  <h2>Restoring</h2>
  <p>Install Z on the new device, choose restore, pick the file and enter the
  code. History and contacts come back; sessions do not — your device
  re-establishes them with each contact, so no key material is ever replayed.
  Contacts may see your safety number change, which is why
  <a href="/verify">verification</a> exists.</p>

  <h2>Automatic backups</h2>
  <p>Optional, and off by default. Enabling it stores your recovery code in the
  encrypted vault, because an unattended backup cannot ask you for one. That
  is a real trade-off and the app says so where you switch it on rather than
  leaving it implicit.</p>
`
);

const SELF_HOST_HTML = page(
  '/self-host',
  'Self-host the Z relay — one command, your hardware',
  'Run the relay yourself: one command, your hardware, and the app points wherever you tell it.',
  `
  <h1>Self-host the relay</h1>
  <p class="lead">The relay is deliberately small and stateless. Running your
  own means your traffic never touches ours — and the page you are reading is
  served by the relay itself, so you can see what you would be running.</p>

  <h2>One command</h2>
  <pre><code>git clone ${REPO}
cd z-messenger/server
docker compose up -d</code></pre>
  <p>Then in the app: Settings → Developer mode → relay address, and enter
  <code>wss://your-host</code>. Anyone you talk to needs to be reachable
  through the same relay, so point your contacts at it too.</p>

  <h2>What it needs</h2>
  <ul>
    <li>Node 20+ or Docker, and a TLS certificate for a public deployment.</li>
    <li>Memory proportional to queued mail, not to your history: nothing is
    stored, and queues expire.</li>
    <li>No database. No disk. There is nothing to back up, which is the
    point.</li>
  </ul>

  <h2>Worth knowing</h2>
  <ul>
    <li>Queued mail lives in RAM and expires after <code>QUEUE_TTL_HOURS</code>
    (72 by default), per envelope. A restart drops it — the relay's own
    restart on a single instance, or the shared store's where several
    instances coordinate through one (<code>render.ha.yaml</code>), which is
    why a relay redeploy there no longer loses what is in flight.</li>
    <li>Rate limits and queue caps are environment variables, so a small host
    stays bounded under load.</li>
    <li><code>/health</code> reports liveness and <code>/metrics</code> exposes
    aggregate delivery counters only — no per-user data.</li>
    <li>Multiple instances can share presence through Redis if you need more
    than one.</li>
  </ul>

  <div class="note">
  <p>Z is source-available, not open source: personal self-hosting is expressly
  permitted, and commercial use or redistribution needs written permission. The
  licence is in the repository.</p>
  </div>
`
);

const ABOUT_HTML = page(
  '/about',
  'About Z — built in London by Secured Cyber Solutions Limited',
  'Built in London by Secured Cyber Solutions Limited, an independent security company.',
  `
  <h1>About</h1>
  <p class="lead">Z is built by <b>Secured Cyber Solutions Limited</b>, an independent
  security company in London.</p>

  <h2>Why it exists</h2>
  <p>Most messengers ask you to trust an operator: to hold your phone number,
  your contact graph and your account, and not to look. Z is an attempt to
  build one where that trust is not required — where the server is designed to
  be useless to an attacker who takes it, and where the claims are specified
  precisely enough that someone else can check them.</p>

  <h2>How it is built</h2>
  <p>The protocol is published and frozen, the test vectors are in the
  repository, and every change is re-verified by independent implementations
  before it ships. Design decisions that affect the security model are written
  down as records in the open, including the ones that record a mistake and
  its correction.</p>

  <h2>Licence</h2>
  <p>Proprietary and source-available under the Z Messenger Licence, not open
  source. You may read it, build it and self-host it for personal use.
  Commercial use and redistribution need written permission.</p>

  <h2>Contact</h2>
  <p>Security reports and everything else:
  <!--email_off--><a href="mailto:support@securedcybersolutions.co.uk">support@securedcybersolutions.co.uk</a><!--email_on-->. If you are
  reporting a vulnerability, say so in the subject line and we will reply
  before doing anything else.</p>
`
);

const PRIVACY_HTML = page(
  '/privacy',
  'Z — privacy policy',
  "No number, email or contacts. See the full data map of what exists and where it lives.",
  `
  <h1>Privacy policy</h1>
  <p class="muted">Effective 3 December 2026 · applies to the Z app, the relay
  service at zmessengers.com, the transparency log at kt.zmessengers.com, and
  the handle log at handles.zmessengers.com and its witness at
  handle-witness.zmessengers.com</p>

  <p>Z is built so that, wherever it can be, we <i>cannot</i> know things about
  you, rather than merely promising not to look — and where we can, this page
  says so. It describes exactly what data exists, where it lives, and what the
  operator of the relay, the transparency log, the handle log and its witness,
  and Cloudflare in front of them, can and cannot see.</p>

  <h2>What we never collect</h2>
  <ul>
    <li>No accounts, passwords, phone numbers or email addresses — the app has
    no registration at all. A <a href="#handles">handle</a> is optional, public
    by design, and never asked for.</li>
    <li>No message content: every message and attachment is end-to-end
    encrypted on your device (double-ratchet, forward-secret). The relay can
    never decrypt it and holds no keys.</li>
    <li>No contact lists, address-book access, or social graph stored on our
    servers — contacts exist only inside your device's encrypted vault. The
    transparency log does learn which groups of accounts your app checks your
    contacts among: see below.</li>
    <li>No analytics, no advertising, no tracking SDKs, no crash reporting.</li>
  </ul>

  <h2>What exists on your device</h2>
  <p>Your identity keys, contacts, messages and attachments are stored only on
  your device, in a vault encrypted with XChaCha20-Poly1305. The vault key
  lives in your operating system's keystore, optionally protected by an app
  passphrase or your device's biometrics. "Wipe everything" in Settings
  destroys all of it irreversibly. An <a href="/backup">encrypted backup</a> is
  written only when you ask for one, and only where you choose to put it.</p>

  <h2>What the relay handles, and for how long</h2>
  <p>To move a message from you to a recipient, the relay momentarily handles:
  ciphertext (undecryptable to it), the opaque mailbox ID it is addressed to
  (a hash, not a key or a name), and the network connection carrying it.
  Envelopes are sealed, so the relay is not told which mailbox sent them,
  and padded to fixed size buckets. Queued ciphertext for offline recipients is
  held <b>in RAM only</b>, is deleted the moment the recipient confirms
  delivery, and expires after at most 72 hours. The relay writes nothing to
  disk — its code is tested to contain no disk-write calls. This service runs
  as two copies behind one address, which share queued mail through a store
  the host keeps in memory with saving switched off and no public address; the
  same ciphertext, the same operator, the same host, and nothing written down
  anywhere. Restarting that memory erases everything it held. Operational logs
  contain aggregate connection counts only, never message data.</p>

  <h2>The transparency log</h2>
  <p>To check that the devices your contacts' apps announce are the ones their
  accounts published, the app uses a public transparency log at
  kt.zmessengers.com. It is on by default. When your account's device list
  changes, the app publishes it there: your account's public key, the list's
  version and fingerprint, and the list itself, sealed under a key derived from
  your public key — which we receive with it, so we can read it. And the app
  checks your contacts there up to four times a day — at a random time, or,
  on a phone almost always, a few seconds after you open the app, because a
  phone is rarely running at the random time the check is due — from
  your IP address, asking for groups of 32 to 64 accounts at a time, padded
  with decoy groups it keeps, and never for a contact by name. So the log's
  operator, which is us, and its host see which groups your IP address asks
  about — your contacts' among decoys they cannot tell apart — and when you
  add a contact outside them, and, since on a phone the check almost always
  runs just after you open the app, roughly when you open it, up to four
  times a day — but not your contact list. Versions of the app
  before 4.1.0 asked for each contact by name, which did show it. The log
  keeps what is published for good; that is what makes it a log. The log
  service does not record requests;
  the infrastructure in front of it keeps request logs under its own terms. You
  can point the app at another log, or at none, in Settings once Developer mode
  is on.</p>

  <h2 id="handles">Handles (optional)</h2>
  <p>A handle is a name, like @alex.42, that people can look up to send a
  contact request. It is optional: the app never asks for one, and it sends
  nothing about handles until you claim one or look one up. From version 4.11.0
  the app is pointed at a handle service (a public handle log and a witness
  that checks it), so you can claim, pause or give one up.</p>
  <p>If you claim one, the app publishes a record of it to a public
  handle log: keys made for the handle — never your account's key — how much
  work a request to it must cost, and a commitment to its recovery code, under
  a label computed from the handle, with the hour it was published. The
  recovery code itself is shown to you once and stored nowhere, by us or by
  the app. Anyone can look a handle up. The log keeps every record for good,
  as a log must; giving a handle up publishes a last record that takes no
  requests. When you claim, change or look up a handle, the log's operator
  sees your IP address — and of a lookup, only a group of 32 to 64 handles
  (every handle in the log, while it holds fewer than 32), not which one. The
  log's operator also sees your IP address each time the phone that holds a
  handle reads the handle's inbox — a few seconds after you open the app, then
  about every 15 minutes while it is open — because the app reads the
  handle's record from the log first. The log's witness (a separate service
  that checks the log, run by the same operator, so not an independent check)
  is asked for its latest record at every lookup, and, on the phone that holds
  a handle, about every 15 minutes while the app is open (at most once in ten
  minutes, before each read of the handle's inbox), when the app reads its own
  record, and when it checks a request it sent. So the log's operator and the
  witness's host each see your IP address and roughly when the app is open;
  the witness never sees which handle. Nothing goes to either if
  you never claim or look up a handle. Requests to your handle go to an inbox at the relay made for
  the handle, not to your own mailbox: the relay sees how many arrive and when,
  and the IP address your device reads them from. A request you send to a
  handle carries your display name and public key to whoever holds it.</p>

  <h2>Push notifications (Android)</h2>
  <p>Push is on by default on Android, and used only if you allow Z
  notifications. Then the app registers an opaque Firebase Cloud Messaging
  token with the relay, so it can send a <b>content-free wake signal</b>
  ("you have mail") when a message arrives while the app is closed. Without
  that permission nothing is registered, and if you take it away later the
  app withdraws its registration the next time it starts or comes back to the
  front. The notification contains no message content and no sender. The
  token is held in relay RAM until 30 days after your app last connected, and
  is deleted when you turn push off in Settings — if you do that while your
  phone is offline, as soon as it is back. Delivery of the
  wake signal is performed by Google Firebase under
  <a href="https://firebase.google.com/support/privacy">Google's privacy
  terms</a>; Google never receives message content. With push off, none of
  this exists.</p>

  <h2>What the operator could technically observe</h2>
  <p>Honesty requires stating this: like any server on the internet, a running
  relay can transiently observe connection metadata — the IP address of a
  connection and the timing of encrypted envelopes passing through RAM. Z does
  not record, store, or analyse this, and its RAM-only design means there is no
  historical record to hand over: a subpoena for stored data would yield
  nothing, because nothing is stored. Sealed sender and size padding are
  implemented, so an envelope in transit does not identify its sender and its
  length reveals little; what remains is that a mailbox is active — and the
  timing of delivery receipts. The app holds each receipt back for a random
  five seconds to a minute, so a single one no longer pairs a sender with a
  recipient; a pattern over many messages still can, and you can turn
  receipts off.</p>
  <p>This service — the relay, the transparency log, and the handle log and
  its witness — is reached through Cloudflare, which terminates the encrypted
  connection (TLS) in front of it. Cloudflare therefore sees, beside your IP
  address, the same connection metadata the relay does: the mailbox ID your
  device connects as, the mailbox each envelope is addressed to and its padded
  size, your push token, and which groups of accounts your app asks the
  transparency log about — and, of handles, what the handle log and its
  witness see. It never
  sees message contents, which are end-to-end encrypted inside that
  connection. Running your own relay and logs removes it from the path.</p>

  <h2>Your choices</h2>
  <ul>
    <li>Turn push off in Settings; the app works fully without it.</li>
    <li>Turn delivery and read receipts off in Settings › Privacy; the people
    who write to you then see one tick, never two.</li>
    <li>Turn the transparency log off, or point it at your own, in Settings
    once Developer mode is on.</li>
    <li>Handles are optional: if you never claim one, nothing goes to the
    handle log or its witness. Looking one up contacts both, and a phone that
    holds a handle contacts both about every 15 minutes while the app is open;
    the witness is a separate service run by the same operator, and both see
    your IP address.</li>
    <li><a href="/self-host">Point the app at your own relay</a> so no traffic
    touches ours.</li>
    <li>Delete everything at any time with Settings → Wipe everything. There is
    nothing server-side to request deletion of. A handle record is the exception:
    it stays in the public handle log for good, even after you give the handle
    up, and wiping the app does not give it up. Give a handle up in Settings →
    Your handle first if you mean it to stop taking requests.</li>
  </ul>

  <h2>Children</h2>
  <p>Z is not directed at children under 13, and we do not knowingly collect
  information from anyone — child or adult.</p>

  <h2>Changes &amp; contact</h2>
  <p>Material changes to this policy will be published at this address with an
  updated effective date. Questions:
  <!--email_off--><a href="mailto:support@securedcybersolutions.co.uk">support@securedcybersolutions.co.uk</a><!--email_on-->.</p>
`
);

/**
 * Digital Asset Links for Android App Links (17.3b).
 *
 * With this file served at /.well-known/assetlinks.json, Android verifies the
 * link on install and opens https://www.zmessengers.com/i#<code> straight in the
 * app. Without it there is no chooser on Android 12 or later: an unverified
 * https filter is never offered, the link opens in the browser, and the /i
 * page below is what the person sees — so that page tells them how to hand
 * the invite to the app by hand. Verification also needs the file fetched
 * from the exact host in the link with a 200, not through a redirect.
 *
 * The fingerprint is NOT in this repository, and not because it is secret —
 * it is published in this very file — but because it belongs to the Play App
 * Signing key, which only the account holder can read out of the Play
 * Console. It arrives as ANDROID_CERT_SHA256 (comma-separated for a key
 * rotation, which needs both listed at once); with it unset the route is not
 * served at all, which is the honest answer: an unverifiable claim about
 * which app owns these links is worse than no claim.
 *
 * Returns null when there is nothing to say.
 */
function androidAssetLinks(raw) {
  const prints = String(raw || '')
    .split(',')
    .map((s) => s.trim().toUpperCase())
    .filter((s) => /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/.test(s));
  if (prints.length === 0) return null;
  return `${JSON.stringify(
    [
      {
        relation: ['delegate_permission/common.handle_all_urls'],
        target: {
          namespace: 'android_app',
          package_name: 'com.zmessenger.www',
          sha256_cert_fingerprints: prints,
        },
      },
    ],
    null,
    2
  )}\n`;
}

/**
 * The latest published version, for the in-app "you're behind" check (24.4).
 *
 * Served at /latest.json only when Z_LATEST_VERSION is set — 404 otherwise, the
 * same honest shape as assetlinks above: an unset version is no claim, not a
 * claim of "0", so a self-hoster who does not set it simply never prompts their
 * users. Read at request time, so setting it is a restart, not a redeploy.
 *
 * The value is the operator's to set on each release. A string that is not a
 * plain semver is treated as unset, so a typo cannot ship a junk "latest" to
 * every client. The body carries the version and the releases page and nothing
 * per-user: the client derives this URL from the relay it already dials
 * (§24.4), so no new host is contacted and the request names nobody.
 *
 * Returns null when there is nothing to say.
 */
function latestJson(raw) {
  const v = String(raw || '').trim();
  if (!/^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$/.test(v)) return null;
  return `${JSON.stringify({ version: v, url: RELEASES }, null, 2)}\n`;
}

const INVITE_HTML = page(
  '/i',
  'Someone invited you to Z',
  'You have been invited to Z, a messenger with no account and no phone number. Install it, open the invite again, and the app finishes adding your contact.',
  `
  <h1>Someone invited you to Z</h1>
  <p class="lead">Z is a messenger with no account, no phone number and a
  relay that holds nothing. Install it, open this link again, and the app
  finishes adding whoever invited you.</p>

  <div class="btns">
    <a class="btn" href="${PLAY}">Get Z — Google Play</a>
    <a class="btn alt" href="${RELEASES}">Android (APK)</a>
  </div>
  <p class="muted">Android 7.0 or newer. Windows, macOS and Linux builds are
  on the <a href="/download">download page</a>.</p>

  <h2>Already have Z, and it did not open?</h2>
  <p>Copy this page's address, open Z, go to <strong>Add contact →
  CONNECT</strong>, paste it into <strong>I have an invite</strong> and tap
  Open. The invite is the part after the <code>#</code>; Z reads it from the
  link and never sends it anywhere.</p>

  <h2>This page never received your invite</h2>
  <p>The invite is the part of the link after the <code>#</code>. Browsers do
  not send that part to a server — it reached your device and stopped there.
  So this page is the same page everyone gets: it cannot tell that an invite
  exists, or who sent it. That is not a promise we are asking you to take on
  trust; it is how the web works, and your browser's network tab will show
  you the request that was made.</p>

  <h2>What happens when you open it in the app</h2>
  <p>The invite works once and then expires. Finishing it shows you and the
  person who invited you the same eight-digit number: read it to each other,
  and if it matches, nobody was in the middle — not us, not the network, not
  whoever could see the message that carried the link. If it does not match,
  the app's only offer is to stop.
  <a href="/how-it-works">How it works</a>.</p>
  <p class="muted">Nobody invited you? <a href="/download">Install Z</a> and
  you can invite someone yourself. Google Play and the Google Play logo are
  trademarks of Google LLC.</p>
`
);

/**
 * The page a public introduction link lands on (39.2; ADR 0032, PROTOCOL
 * §21.9): `https://www.zmessengers.com/c#zi1.<code>`.
 *
 * Unlisted, like /i: a link is something somebody published, not a place to
 * browse to. The code is in the fragment, which no browser sends, so this is
 * the same page for every link, and no script on it could read the code even
 * if one were added (none is: the site has no scripts, which
 * server/test/pages.test.js holds over every route). No build's Android
 * filter claims /c, and introLinksEnabled is false, so the shipped app does
 * not open a public link. This page says that, rather than telling someone
 * to update and paste.
 * And it says that a link verifies nothing.
 */
const LINK_HTML = page(
  '/c',
  'A public link to someone on Z',
  'This address is the shape of a public link to someone on Z. This version of Z does not open public links. A link verifies nothing.',
  `
  <h1>A public link to someone on Z</h1>
  <p class="lead">This address is the shape of a public introduction link.
  This version of Z does not open public links, and the build you can install
  today will not send a request from one.</p>

  <div class="btns">
    <a class="btn" href="${PLAY}">Get Z — Google Play</a>
    <a class="btn alt" href="${RELEASES}">Android (APK)</a>
  </div>
  <p class="muted">Android 7.0 or newer. Windows, macOS and Linux builds are
  on the <a href="/download">download page</a>.</p>

  <h2>This version cannot open it</h2>
  <p>Public links are switched off in the app you can install today. Installing
  Z does not turn them on. The link is the part after the <code>#</code>,
  which this page never receives.</p>

  <h2>A link verifies nothing</h2>
  <p>Anyone can put a link on a page, and whoever controls the page can change
  it. If a later version sent a request, whoever made the link would see your
  name and your contact code, and nothing else would happen unless they
  accepted. If they did,
  compare safety numbers with them before you trust that they are who the page
  says. <a href="/verify">How verifying works</a>.</p>

  <h2>This page never received the link</h2>
  <p>The link's code is the part after the <code>#</code>. Browsers do not send
  that part to a server, so this page is the same page everyone gets: it cannot
  tell which link brought you here, or whose it is.</p>
  <p class="muted">Google Play and the Google Play logo are trademarks of
  Google LLC.</p>
`
);

// path → html, used by the server's request listener and by the tests.
const ROUTES = new Map([
  ['/', LANDING_HTML],
  ['/index.html', LANDING_HTML],
  ['/how-it-works', HOW_IT_WORKS_HTML],
  ['/privacy', PRIVACY_HTML],
  ['/download', DOWNLOAD_HTML],
  ['/security', SECURITY_HTML],
  ['/verify', VERIFY_HTML],
  ['/features', FEATURES_HTML],
  ['/self-host', SELF_HOST_HTML],
  ['/devices', DEVICES_HTML],
  ['/backup', BACKUP_HTML],
  ['/about', ABOUT_HTML],
  ['/i', INVITE_HTML],
  ['/c', LINK_HTML],
]);

// Trailing-slash forms answer identically, so a sitelink cannot 404 on a
// stray slash.
for (const [path, html] of [...ROUTES]) {
  if (path !== '/' && !path.endsWith('/')) ROUTES.set(`${path}/`, html);
}

// RFC 9116. Served at /.well-known/security.txt so a researcher who has found
// something does not have to guess where to send it — the commonest reason a
// report never arrives is that there was nowhere obvious to put it.
//
// `Expires` is mandatory and is a promise that this file is still being
// looked after. server/test/security_txt.test.js FAILS once it is in the past,
// so the file cannot quietly rot into a dead contact address.
const SECURITY_TXT = `# Z (z-messenger) — security contact
# Policy, scope and safe harbour: https://github.com/FluffyHorizon1/z-messenger/blob/main/docs/VDP.md

Contact: https://github.com/FluffyHorizon1/z-messenger/security/advisories/new
Contact: mailto:support@securedcybersolutions.co.uk
Expires: 2027-09-09T00:00:00.000Z
Preferred-Languages: en
Canonical: https://www.zmessengers.com/.well-known/security.txt
Policy: https://github.com/FluffyHorizon1/z-messenger/blob/main/docs/VDP.md
Acknowledgments: https://github.com/FluffyHorizon1/z-messenger/blob/main/docs/VDP.md#thanks
`;

// Crawlers. Cloudflare may prepend its own content-signals comment when the
// origin does not serve this file; a real robots.txt is what carries the
// sitemap. /health and /metrics are operational, not pages.
const ROBOTS_TXT = `User-agent: *
Allow: /

Disallow: /health
Disallow: /metrics
Disallow: /latest.json

Sitemap: ${ORIGIN}/sitemap.xml
`;

const SITEMAP_XML = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${['/', ...PAGES.map(([path]) => path), '/i', '/c']
  .map((path) => `  <url><loc>${canonicalUrl(path)}</loc></url>`)
  .join('\n')}
</urlset>
`;

module.exports = {
  LANDING_HTML, PRIVACY_HTML, SECURITY_TXT,
  FAVICON_SVG, FAVICON_ICO, OG_PNG, APPLE_TOUCH_PNG,
  ROUTES, PAGES, STYLE, androidAssetLinks, latestJson,
  ROBOTS_TXT, SITEMAP_XML, ORIGIN,
};
