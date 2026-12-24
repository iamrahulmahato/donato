<div align="center">

<img src="docs/assets/donato-logo.svg" width="760" alt="Donato logo: Bindu, a cartoon blood drop, blinks and waves next to the word DONATO">

### Find blood donors near you. Match by blood type, see who is closest, and chat before you meet at a blood bank.

[![Live site](https://img.shields.io/badge/live-donato--ae8q.onrender.com-DB3024?style=flat-square)](https://donato-ae8q.onrender.com)
![Node.js 18+](https://img.shields.io/badge/Node.js-18%2B-339933?style=flat-square&logo=nodedotjs&logoColor=white)
![Express 4](https://img.shields.io/badge/Express-4-000000?style=flat-square&logo=express&logoColor=white)
![MongoDB](https://img.shields.io/badge/MongoDB-Mongoose_7-47A248?style=flat-square&logo=mongodb&logoColor=white)
![Socket.IO 4](https://img.shields.io/badge/Socket.IO-4-010101?style=flat-square&logo=socketdotio&logoColor=white)
![Pug 3](https://img.shields.io/badge/Pug-3-A86454?style=flat-square&logo=pug&logoColor=white)
![Lighthouse SEO 100](https://img.shields.io/badge/Lighthouse_SEO-100-0CCE6B?style=flat-square&logo=lighthouse&logoColor=white)
[![MIT license](https://img.shields.io/badge/license-MIT-191A2C?style=flat-square)](LICENSE)

**[Open the live site](https://donato-ae8q.onrender.com)** · [Features](#features) · [Run it locally](#getting-started) · [How it works](#how-it-works) · [Interview guide](#interview-guide)

</div>

<br>

<img src="docs/screenshots/home.jpg" width="100%" alt="Donato home page: the word DONATO, Bindu waving on a red disc, and a card that says Blood, found next door">

## Contents

- [Why Donato](#why-donato)
- [Features](#features)
- [Screenshots](#screenshots)
- [Tech stack](#tech-stack)
- [How it works](#how-it-works)
- [Project structure](#project-structure)
- [Getting started](#getting-started)
- [Routes, API and socket events](#routes-api-and-socket-events)
- [Data models](#data-models)
- [Security and privacy](#security-and-privacy)
- [SEO](#seo)
- [Performance and accessibility](#performance-and-accessibility)
- [Deployment](#deployment)
- [Interview guide](#interview-guide)
- [Roadmap](#roadmap)
- [Team](#team)
- [Credits and license](#credits-and-license)

## Why Donato

When someone needs blood, the request usually travels through phone calls and forwarded WhatsApp messages, and finding a matching donor depends on who you happen to know. Most of the time the right donor lives nearby but is not in anyone's contacts.

Donato puts those donors in one place. Every donor keeps a card with their blood group and location. Someone who needs blood sees the donors who match, closest first, and can message them straight away to agree on a time at a blood bank.

## Features

**Find and contact donors**

- **Blood type matching.** Exact type by default, or every type that can give red cells to you (`/donors?match=compatible`).
- **Closest first.** Distance from your saved location (Haversine formula), with 5, 15 and 45 km filters and a name or city search.
- **Real-time chat.** Online status, typing indicator, delivery ticks, unread counts and day separators. Messages are stored, so the history is there after a reload.
- **Privacy by default.** Donor details sit behind a login. Phone numbers and street addresses are never shared; the APIs return only name, blood group, city and state.

**Be a donor**

- **Donor card** with blood group, gender, age, city and location (filled in with the browser's location button).
- **Donation log** with date, kind (whole blood, platelets or plasma) and place, plus a countdown to the next date you can give: 90 days for men, 120 days for women, following India's NBTC guidelines.
- **"Can I give today?"** A four-question check on the home page.
- **Compatibility explorer.** Tap any of the 8 blood types to see who it can give to and receive from.
- Password reset by email, email verification and account deletion.

**Design and motion**

- **Bindu, the mascot.** His eyes follow your pointer, he hops and throws hearts when poked, and he covers his eyes while you type a password.
- **Scroll scenes in plain JavaScript.** A first-visit intro, a pinned sideways rail through the blood types, a word-by-word manifesto, counters, and marquees that speed up as you scroll.
- **Reduced motion respected.** With the system setting on, there is no intro and no pinned scrolling, and everything is visible straight away.
- **Hindi next to English.** Devanagari labels such as रक्तदान (blood donation) give the site its own voice.

**Fast and easy to find**

- Server-rendered pages with unique titles and descriptions, canonical links, link-preview cards, structured data, `sitemap.xml` and `robots.txt`.
- Lighthouse on mobile: SEO, Accessibility and Best Practices score 100 on every page tested, and the home page's largest paint on a throttled phone dropped from 5.8 s to 2.5 s.

## Screenshots

| Blood types rail | Type match |
| :---: | :---: |
| <img src="docs/screenshots/blood-types.jpg" alt="Blood types section: Eight types. One pulse, next to the O negative panel"> | <img src="docs/screenshots/type-match.jpg" alt="Who fits whom: O negative selected, showing it gives to all 8 types"> |
| **Donors near you** | **Real-time chat** |
| <img src="docs/screenshots/donors.jpg" alt="Donors page with filters and donor cards sorted by distance"> | <img src="docs/screenshots/chat.jpg" alt="Chat page with a conversation list and an open conversation"> |
| **Donor card and eligibility** | **Can I give today?** |
| <img src="docs/screenshots/donor-card.jpg" alt="Account page: donor card, stats and Ready to give again"> | <img src="docs/screenshots/eligibility-check.jpg" alt="Eligibility check with four yes or no questions"> |

<img src="docs/screenshots/mobile.jpg" width="100%" alt="Three phone screens: home, donors and chat">

<sub>Screenshots use demo data. The people in them are not real.</sub>

## Tech stack

| Layer | Technology | Why it was chosen |
| --- | --- | --- |
| Runtime | Node.js 18+ | One language on the server and in the browser |
| Web server | Express 4 | Small, well known, clear middleware chain |
| Views | Pug 3, rendered on the server | Pages arrive complete: fast first paint, readable by search engines without running JS |
| Database | MongoDB with Mongoose 7 | Flexible donor profiles, GeoJSON points for location, aggregation for the inbox |
| Sessions | express-session with connect-mongo | Sessions survive restarts, and the chat socket reuses them |
| Auth | Passport (local strategy) and @node-rs/bcrypt | Email and password login with hashed passwords |
| Real-time | Socket.IO 4 | Rooms, acknowledgements and reconnection built in |
| Security | lusca (CSRF), express-rate-limit, validator | Tokens on every form, request limits, input checks |
| Email | Nodemailer (SMTP) | Password reset and verification links |
| Styles | Dart Sass, Bootstrap 5 variables, own design system | Bootstrap's reset and grid, Donato's look in its own partials |
| Front-end JS | Vanilla JS, Web Animations API, IntersectionObserver | No framework or animation library to download |
| Fonts | Dela Gothic One, Zen Kaku Gothic New, DotGothic16, Anek Devanagari | Self-hosted and trimmed to the characters in use |
| Tests | Mocha, Chai, Supertest, mongodb-memory-server | Model tests against a real in-memory MongoDB |
| Hosting | Render | A long-running Node process, so WebSockets work |

## How it works

### Architecture

```mermaid
flowchart LR
  subgraph Browser
    P["Pug pages + main.js<br/>(motion, widgets)"]
    C["Chat page<br/>Socket.IO client"]
  end
  subgraph Server["Node.js + Express (app.js)"]
    MW["Middleware<br/>compression, rate limits,<br/>session, Passport, CSRF"]
    CT["Controllers<br/>home, user, donors, chat"]
    WS["Socket.IO server<br/>(chat.js)"]
  end
  DB[("MongoDB<br/>users, chats,<br/>donations, sessions")]
  P -- "HTTP: pages, forms, JSON" --> MW
  MW --> CT
  C -- WebSocket --> WS
  WS -. "same session" .- MW
  CT --> DB
  WS --> DB
  MW --> DB
```

The app follows a classic MVC layout. Routes in `app.js` hand requests to controllers, controllers read and write Mongoose models, and Pug templates render the result. The chat runs on the same HTTP server through Socket.IO and reads the same session as Express, so it always knows who is logged in.

### What happens on a request

Middleware runs in this order in `app.js`:

1. `compression` gzips the response.
2. `robots.txt` and `sitemap.xml` are answered before any session is created, so crawler visits don't fill the session store.
3. Body parsing, then rate limits: 1,000 requests per 15 minutes for the site, 100 per minute for chat.
4. `express-session` loads the session from MongoDB, and Passport turns its user id into `req.user`.
5. Flash messages and view locals are set, including the canonical URL for SEO tags.
6. `lusca` checks the CSRF token on every POST and adds security headers.
7. Static files (cached for a year, with versioned URLs), then the routes, then the 404 and error handlers.

### Donor matching

Blood type rules live in one file, `config/bloodTypes.js`, and every part of the app reads them from there: donor search, the home page explorer and the type badges.

| Blood type | Can give red cells to | Can receive from |
| --- | --- | --- |
| O− | everyone | O− |
| O+ | O+, A+, B+, AB+ | O−, O+ |
| A− | A−, A+, AB−, AB+ | O−, A− |
| A+ | A+, AB+ | O−, O+, A−, A+ |
| B− | B−, B+, AB−, AB+ | O−, B− |
| B+ | B+, AB+ | O−, O+, B−, B+ |
| AB− | AB−, AB+ | O−, A−, B−, AB− |
| AB+ | AB+ | everyone |

`controllers/donorController.js` builds the query from the logged-in user's type (exact, or `$in` the types they can receive from), leaves the user out of the results, and loads only public fields. It then works out each donor's distance with the Haversine formula and sorts closest first. Donors without a location go last. The distance chips and search box on the page filter the cards in the browser without a reload.

### Chat

```mermaid
sequenceDiagram
  participant A as Asha's browser
  participant S as Socket.IO server
  participant DB as MongoDB
  participant B as Ravi's browser
  A->>S: connect (session cookie)
  S->>S: read the user id from session.passport.user, join room user:ID
  A->>S: private message { to, content }
  S->>S: trim, max 2,000 characters, valid recipient
  S->>DB: save Chat { sender, receiver, message }
  S-->>B: private message (every tab in Ravi's room)
  S-->>A: private message:sent (Asha's other tabs)
  S-->>A: ack { ok, createdAt }, the bubble gets its tick
  B->>S: typing { to, typing }
  S-->>A: typing
  B->>DB: opens the chat: POST /api/chat/mark-read (through Express)
```

- **Authentication.** `io.engine.use(sessionMiddleware)` runs the Express session on the socket handshake. A socket without a logged-in session is refused, and the client never sends its own user id.
- **Rooms.** Every user joins `user:<id>`, so all of their tabs get each message.
- **Presence.** A user is online while their room has at least one socket. The server broadcasts `presence` when the first tab connects and when the last one closes.
- **Inbox.** `GET /api/chat/conversations` runs an aggregation: match the user's messages, sort by date, group by the other person with the last message and an unread count, sort by the newest message, then look up each person's public profile.

### Front-end motion

`public/js/main.js` (about 1,100 lines, no dependencies) runs every animation from one shared `requestAnimationFrame` loop. Each scene reports its scroll progress as a CSS variable (`--p`, smoothed with linear interpolation), and the styles turn that into movement, so the browser only animates `transform` and `opacity`. IntersectionObserver starts reveals and scenes only when they come into view, and ResizeObserver keeps the measurements right. The first-visit intro uses the Web Animations API, and page changes use View Transitions where the browser supports them. If `prefers-reduced-motion` is on, the script skips all of it.

## Project structure

```text
donato/
├── app.js                   Express app: middleware, routes, errors, server start
├── chat.js                  Socket.IO server: session auth, rooms, presence, typing, messages
├── config/
│   ├── bloodTypes.js        the 8 blood types and their compatibility tables
│   ├── passport.js          local login strategy and the isAuthenticated guard
│   └── site.js              SEO: site URL, canonical links, sitemap, robots.txt, structured data
├── controllers/
│   ├── home.js              home page
│   ├── user.js              login, signup, profile, password reset, email check, donation log
│   ├── donorController.js   donor search: exact or compatible types, closest first
│   └── chatController.js    conversation list, chat history, mark as read
├── models/
│   ├── User.js              account and donor profile (blood group, GeoJSON location)
│   ├── Chat.js              one chat message
│   └── Donation.js          one donation log entry
├── views/                   Pug templates: layout, partials (header, footer, icons, mascot), pages
├── public/
│   ├── css/                 SCSS: _fonts, _tokens, _base, _components, _layout, _home, _pages
│   ├── js/main.js           every animation and widget, in vanilla JS
│   ├── fonts/               self-hosted woff2 files and their OFL licences
│   └── og-image.png …       link-preview image, logo, favicons
├── docs/                    README logo and screenshots
├── test/                    Mocha tests
└── render.yaml              Render build and start settings
```

## Getting started

**You need** Node.js 18 or newer, and MongoDB (installed locally, or a free [MongoDB Atlas](https://www.mongodb.com/atlas) cluster).

```bash
git clone https://github.com/iamrahulmahato/donato.git
cd donato
npm install            # also compiles the stylesheet
cp .env.example .env   # on Windows: copy .env.example .env
npm run dev            # http://localhost:3000
```

Open `.env` and set at least `MONGODB_URI` and `SESSION_SECRET`. Then create an account at `/signup` and fill in your donor card at `/account`. To try the chat, sign up a second account in a private window and message one account from the other.

### Environment variables

| Name | Required | What it does |
| --- | :---: | --- |
| `MONGODB_URI` | yes | MongoDB connection string, for example `mongodb://127.0.0.1:27017/donato` |
| `SESSION_SECRET` | yes | Long random string used to sign session cookies |
| `NODE_ENV` | | `production` turns on secure cookies and hides error details |
| `PORT` | | Port to listen on (default `3000`) |
| `SITE_URL` | | Public address for canonical links and the sitemap (default `https://donato-ae8q.onrender.com`). Use `http://localhost:3000` locally |
| `GOOGLE_SITE_VERIFICATION` | | Content of the Google Search Console HTML-tag check |
| `SMTP_HOST`, `SMTP_USER`, `SMTP_PASSWORD`, `SITE_CONTACT_EMAIL` | | Outgoing email for password reset and verification |

### Scripts

| Command | What it does |
| --- | --- |
| `npm run dev` | Compile the stylesheet, then start the server with nodemon (restarts when JS changes) |
| `npm start` | Start the server |
| `npm run build` | Compile `public/css/main.scss` into a minified `main.css` |
| `npm test` | Run the tests with Mocha against an in-memory MongoDB |
| `npm run lint` | Run ESLint (Airbnb rules) |

Styles are compiled once when the server starts. After changing SCSS, run `npm run build`, then type `rs` in the dev server's terminal so the stylesheet gets a new versioned URL.

## Routes, API and socket events

<details>
<summary><b>Pages</b></summary>

| Method and path | Login | What it does |
| --- | :---: | --- |
| `GET /` | | Home page |
| `GET /donors` | | Donors who match your type, closest first. Add `?match=compatible` for every compatible type |
| `GET /about` | | About page |
| `GET, POST /signup` | | Create an account |
| `GET, POST /login`, `GET /logout` | | Log in and out |
| `GET, POST /forgot` | | Ask for a password reset email |
| `GET, POST /reset/:token` | | Set a new password from the emailed link |
| `GET /account` | ✓ | Donor card, stats, donation log, password and danger zone |
| `POST /account/profile` | ✓ | Save the donor card |
| `POST /account/password` | ✓ | Change password |
| `GET /account/verify`, `GET /account/verify/:token` | ✓ | Send and confirm the email check |
| `POST /account/donations` | ✓ | Log a donation |
| `POST /account/donations/:id/delete` | ✓ | Remove a donation |
| `POST /account/delete` | ✓ | Delete the account |
| `GET /chat?userId=` | ✓ | Chat, optionally opened with one person |
| `GET /messages` | ✓ | Inbox |
| `GET /robots.txt`, `GET /sitemap.xml` | | Files for search engines |

</details>

<details>
<summary><b>JSON API</b> (all need a login)</summary>

| Method and path | Returns |
| --- | --- |
| `GET /api/chat/conversations` | One entry per person: their public profile, the last message and the unread count, newest first |
| `GET /api/chat/history/:otherUserId` | Every message with that person, oldest first |
| `POST /api/chat/mark-read/:otherUserId` | Marks their messages to you as read (sends the CSRF token in `X-CSRF-Token`) |
| `GET /api/user/:id` | Public profile: name, blood group, city, state |

</details>

<details>
<summary><b>Socket.IO events</b></summary>

| Direction | Event | Data |
| --- | --- | --- |
| client → server | `private message` | `{ to, content }`, answered with `{ ok, createdAt }` or `{ ok: false, error }` |
| client → server | `typing` | `{ to, typing }` |
| client → server | `presence:query` | an array of up to 200 user ids, answered with `{ id: online }` |
| server → client | `private message` | `{ from, to, content, createdAt }` |
| server → client | `private message:sent` | the same data, sent to the sender's other tabs |
| server → client | `typing` | `{ from, typing }` |
| server → client | `presence` | `{ userId, online }` |
| server → client | `chat error` | `{ message }` |

</details>

## Data models

**User** (`models/User.js`): `email` (unique), `password` (bcrypt hash), a password-reset token with its expiry, an email-verification token, `lastPing`, and a `profile`:

| Field | Type | Notes |
| --- | --- | --- |
| `name`, `phone` | String | Phone is never sent to other users |
| `age` | Number | 0 to 120 |
| `gender` | `Male`, `Female`, `Other` | Sets the gap between donations |
| `bloodGroup` | one of the 8 types | |
| `address` | street, city, state, country, postal code | Only city and state are shown to others |
| `location` | GeoJSON `Point`, `[longitude, latitude]` | Used for distance |
| `picture` | String | Optional photo URL, Gravatar otherwise |

**Chat** (`models/Chat.js`): one document per message with `sender` and `receiver` (User references), `message`, `read` and timestamps. Indexed on `{ sender, receiver }` and `{ createdAt }`.

**Donation** (`models/Donation.js`): `user` reference, `donatedAt`, `kind` (whole blood, platelets or plasma), `place`, `volume`, and timestamps. Donations get their own collection instead of an array inside User, so a long history never makes the user document grow.

## Security and privacy

- **Passwords** are hashed with bcrypt (cost 10) and never stored or logged in plain text.
- **Sessions** live in MongoDB for 14 days. The cookie is `HttpOnly`, `SameSite=Lax`, and `Secure` in production.
- **CSRF**: lusca checks a token on every POST. Forms carry it in a hidden field, and the chat page sends it in the `X-CSRF-Token` header.
- **Rate limits**: 1,000 requests per 15 minutes per IP for the site and 100 per minute for chat.
- **Socket auth** comes from the server-side session, never from data the client sends.
- **Input checks**: emails, lengths, age range, blood group and ids are validated on the server. Chat messages are trimmed and capped at 2,000 characters.
- **Output escaping**: Pug escapes everything by default, and the chat inserts message text with `textContent`, so messages can't inject HTML.
- **Least data**: chat and user APIs return only name, blood group, city and state. Donor details need a login, and `robots.txt` plus `noindex` tags keep private pages out of search engines.
- **Headers**: `X-Frame-Options: SAMEORIGIN` and `X-XSS-Protection` from lusca. Production error pages don't show stack traces.

## SEO

- **Server-rendered HTML.** Search engines read the full page without running JavaScript.
- **One title and description per page**, for example "Donato · Find blood donors near you" on the home page.
- **Canonical links** built from `SITE_URL`, so `?query` variants and the Vercel copy count as the same page as the Render site.
- **Link previews.** Open Graph and Twitter tags with a 1200×630 image (`public/og-image.png`).
- **Structured data.** schema.org `Organization` and `WebSite` on the home page, which Google uses for the site name in results.
- **`/sitemap.xml` and `/robots.txt`.** Public pages are listed, and private pages, one-time links and the JSON API are disallowed. Account, chat, inbox, password reset and error pages also carry `noindex`.
- **Speed.** Self-hosted fonts and no unused CSS or JS, because page speed (Core Web Vitals) is part of ranking.

How to get it into Google search results is covered under [Deployment](#get-listed-on-google).

## Performance and accessibility

Lighthouse, mobile profile, ranges over several runs on the local build and the live site:

| Page | Performance | Accessibility | Best practices | SEO |
| --- | :---: | :---: | :---: | :---: |
| Home | 57 to 93 | 100 | 100 | 100 |
| Donors | 89 to 96 | 100 | 100 | 100 |
| About | 96 | 100 | 100 | 100 |

The home page's largest paint is steady at about 2.5 s. Its Performance score moves with the device's CPU load because the scroll scenes, the beating disc and Bindu's eye tracking share an animation loop that starts while the page is still loading. Starting that loop after load and pausing it when nothing moves is the next optimisation.

What made the difference:

- **Fonts are self-hosted.** The Google Fonts stylesheet alone was 556 KB, because the Japanese families ship hundreds of character slices, and it blocked rendering. Now only the Latin files are served, and the Devanagari font is trimmed to the 31 characters the site uses and to weights 600 to 800 (252 KB down to 67 KB). The two fonts that paint first are preloaded.
- **Unused code removed.** Font Awesome and the social-login button styles left the stylesheet (512 KB down to 328 KB, about 50 KB gzipped). jQuery and Bootstrap's JS were not used and are no longer loaded.
- **No font-swap jumps.** The giant outline words and the manifesto wait until the brand fonts are ready, which took layout shift on the About page from 0.81 to 0.
- **Caching.** gzip on every response, and static files cached for a year with versioned URLs (`?v=` from the build time).
- **Accessibility.** Reduced-motion support, a skip link, visible focus styles, labels on icon buttons, `aria-live` regions for chat and toasts, one `h1` per page, and colour contrast that passes WCAG AA. The one exception is the faded words in the About page manifesto, which turn fully visible as you scroll.

## Deployment

The live site runs on **Render** using `render.yaml`:

- **Build:** `npm ci && npm run build` (installs from the lock file and compiles the stylesheet)
- **Start:** `node app.js`
- **Environment:** `NODE_ENV=production`, `MONGODB_URI` (MongoDB Atlas) and `SESSION_SECRET`, set in the Render dashboard

`npm ci` stops if `package-lock.json` doesn't match `package.json`. After changing dependencies, run `npm install` and commit both files.

On Render's free plan the service sleeps when idle, so the first visit after a quiet spell can take about a minute. A paid instance avoids that.

`vercel.json` is also in the repo. Vercel runs the app as serverless functions, which can't hold WebSocket connections, so `chat.js` doesn't start there (`VERCEL` is set) and real-time chat only works on Render.

### Get listed on Google

1. Open [Google Search Console](https://search.google.com/search-console) and add a **URL prefix** property for `https://donato-ae8q.onrender.com`.
2. Choose **HTML tag**, copy the `content` value, add it in Render as `GOOGLE_SITE_VERIFICATION`, redeploy, then press **Verify**.
3. Under **Sitemaps**, submit `sitemap.xml`.
4. Under **URL inspection**, enter the home page address and press **Request indexing**.
5. Optional: [Bing Webmaster Tools](https://www.bing.com/webmasters) can import the site straight from Search Console.

New sites usually appear for their own name ("Donato blood donor") within days to a few weeks. Ranking for general searches such as "blood donor near me" takes longer and needs links from other sites. A custom domain helps too: set `SITE_URL` to it when you move.

## Interview guide

This section helps you present Donato in an interview: what to say, where to point in the code, and the questions that tend to come up. The answers describe how this codebase actually works. Say clearly which parts you built yourself.

### The 30-second pitch

> Donato is a full-stack web app that helps people find blood donors nearby. Donors keep a card with their blood group and location. When someone needs blood, Donato shows matching donors, exact or compatible, sorted by distance, and they can chat in real time to arrange a meeting at a blood bank. We built it with Node.js, Express, MongoDB and Socket.IO, with server-rendered Pug pages and a custom animated interface in plain JavaScript. It's live on Render and scores 100 for SEO in Lighthouse.

### The 2-minute walkthrough

1. **Problem.** Blood requests spread through forwarded messages, and finding a match depends on who you know.
2. **Solution.** Donor profiles with blood group and location, matching by type or compatibility, closest first, and chat so the two people can talk before meeting. Donors also track their donations and see when they can give again.
3. **Architecture.** An Express MVC app: routes, controllers, Mongoose models and Pug views. Sessions are stored in MongoDB and Passport handles login. Socket.IO runs on the same server and reuses the Express session for authentication.
4. **Interesting problems.**
   - Securing the chat socket (the client used to send its own user id).
   - Stopping APIs from leaking whole user documents, phone numbers included.
   - A deploy that kept serving an old version.
   - Making the site fast and visible in search.
5. **Results.** Lighthouse scores 100 for SEO, accessibility and best practices, and home-page LCP went from about 5.8 s to 2.5 s on a throttled phone profile.
6. **Next steps.** A geospatial index for search at scale, chat pagination, and urgent-request notifications.

### Five files to open if they ask to see code

| File | What to show |
| --- | --- |
| `app.js` | The middleware order (rate limit → session → Passport → CSRF → routes), robots and sitemap served before sessions, and the error handler |
| `chat.js` | Session-based socket auth, `user:<id>` rooms, validation, save then emit, acknowledgements, presence |
| `config/bloodTypes.js` | One source of truth for compatibility, used by the server and the views |
| `controllers/donorController.js` | Exact vs compatible query, public-field projection, Haversine distance, sorting |
| `public/js/main.js` | The shared animation loop, scroll scenes, IntersectionObserver and reduced-motion checks |

### Numbers worth remembering

| Fact | Value |
| --- | --- |
| Blood types modelled | 8, with red-cell and plasma compatibility |
| Gap between whole-blood donations | 90 days for men, 120 for women |
| Longest chat message | 2,000 characters |
| Session lifetime | 14 days, stored in MongoDB |
| Rate limits | 1,000 requests per 15 minutes per IP, 100 per minute for chat |
| Lighthouse (mobile) | SEO, Accessibility and Best Practices 100; Performance about 90 or higher on most pages |
| Stylesheet | 512 KB → 328 KB (about 50 KB gzipped) |
| Devanagari font | 252 KB → 67 KB |
| Home page LCP (throttled mobile) | about 5.8 s → 2.5 s |

### Questions you may be asked

<details>
<summary><b>Product and domain</b></summary>

**Why does blood type compatibility matter, and how did you model it?**
A patient can only receive red cells from certain types: O− can give to everyone, and AB+ can receive from everyone. The rules live in `config/bloodTypes.js` as `givesTo` and `receivesFrom` tables, along with labels and colours. Donor search, the home page explorer and the badges all read that one file, so the rules can't drift apart.

**What eligibility rules does the app apply?**
A gap of 90 days for men and 120 for women between whole-blood donations, from India's NBTC guidelines, plus a quick check: age 18 to 65, at least 45 kg, feeling well today, and no new tattoo or piercing in the last 12 months. It's guidance, not a medical decision; the blood bank still screens every donor.

**How do you protect donors' privacy?**
Donor details need a login, and the APIs return only name, blood group, city and state, never phone numbers or street addresses. Private pages are kept out of search engines with `robots.txt` and `noindex`, and session cookies are `HttpOnly` and `Secure` in production.

</details>

<details>
<summary><b>Backend</b></summary>

**Walk me through what happens when someone opens /donors.**
The request goes through compression and the rate limiter. The session is loaded from MongoDB and Passport puts the user on `req.user`. `donorController` builds a query from the user's blood group (exact, or `$in` the compatible types), excludes the user, and selects only profile fields. It computes the distance to each donor with the Haversine formula, sorts closest first, and renders `donors.pug`.

**Why server-rendered Pug instead of React or Next.js?**
Most of the app is lists and forms, so server rendering gives a fast first paint and HTML that search engines can read without running JavaScript. The interactive parts (chat, filters, animations) are small enough for plain JS. The trade-off is less component reuse; if the interface grew much bigger, Next.js would be the next step.

**How does login work?**
Passport's local strategy looks the user up by email and compares the password with the bcrypt hash. On success, the user id is stored in the session; the session lives in MongoDB through connect-mongo, and the browser only holds a signed, `HttpOnly` cookie. `isAuthenticated` middleware guards private routes. Password reset uses a random token that expires, and email verification uses its own random token.

**Why sessions rather than JWT?**
Pages and API are on the same site, so a cookie session is simpler: it can be revoked on the server, no token is stored where JavaScript can read it, and Socket.IO can reuse the same session for the chat. JWTs suit stateless APIs and mobile clients better.

**How do you stop CSRF?**
lusca checks a token on every POST. Forms include it in a hidden field, and the chat page reads it from a `<meta>` tag and sends it in the `X-CSRF-Token` header. The `SameSite=Lax` cookie is a second layer, because browsers don't attach it to cross-site POSTs.

**How do you validate input?**
On the server, with validator.js and Mongoose schema rules: email format, lengths, age between 0 and 120, blood group from the list of 8, and valid MongoDB ids before any lookup. Chat messages are trimmed and limited to 2,000 characters, and a user can't message themselves.

**How are errors handled?**
A 404 handler answers JSON for API or AJAX requests, plain text for missing files, and a branded page for everything else. The main error handler hides details in production. The process logs unhandled promise rejections, and after an uncaught exception it exits a second later so the host can start a clean copy.

</details>

<details>
<summary><b>Database</b></summary>

**Explain your schema design.**
User embeds the donor profile, including blood group and a GeoJSON point, because it's always read together. Chat stores one document per message with sender and receiver references, indexed on `{ sender, receiver }` and `{ createdAt }`. Donations are their own collection, so a long history doesn't grow the user document.

**How is the conversation list built?**
With one aggregation: `$match` messages where the user is sender or receiver, `$sort` by date, `$group` by the other participant (with `$cond`) keeping the latest message and counting unread ones, `$sort` by that latest message, then `$lookup` the other user and keep only public fields.

**How would you make "nearest donors" fast with a million users?**
Today the app loads the matching donors and sorts them in Node, which is fine for a few thousand. At scale I'd add a `2dsphere` index on `profile.location` and use `$geoNear` with a `maxDistance` and a limit, so MongoDB filters and sorts by distance with the index and pages through results.

**How would you keep long chats fast?**
The query already uses the sender/receiver index. The next step is cursor pagination: load the newest 50 messages, then fetch older ones with `createdAt < oldestLoaded` as the user scrolls up.

</details>

<details>
<summary><b>Real-time chat</b></summary>

**How does the chat work end to end?**
Socket.IO is attached to the same HTTP server. Every user joins a room named `user:<id>`, which covers all their tabs. When a message arrives, the server validates it, saves it to MongoDB, emits it to the receiver's room and to the sender's other tabs, and acknowledges the sender, which turns the pending bubble into a delivered one. Typing events are passed straight through, and read status is set through `POST /api/chat/mark-read`.

**How do you authenticate a socket?**
`io.engine.use(sessionMiddleware)` runs the Express session middleware on the handshake, so `socket.request.session.passport.user` holds the logged-in user. A middleware rejects sockets without one. An earlier version trusted a user id sent by the client, which anyone could fake; that was the main security fix in the chat.

**What breaks if you run several servers?**
Presence is worked out from rooms in each server's memory, and an emit only reaches sockets on the same server. I'd add the Socket.IO Redis adapter so events reach every server, use sticky sessions at the load balancer, and keep presence in Redis. Messages are already saved in MongoDB, so no history is lost.

**Why doesn't chat run on Vercel?**
Vercel runs serverless functions that end after each request, so they can't keep a WebSocket open. Render runs a normal long-lived Node process.

**Is the Socket.IO CORS setting safe?**
It allows any origin, but the session cookie is `SameSite=Lax`, so a socket opened from another site doesn't carry the login and gets refused. Locking `origin` to the site's own URL would be a sensible extra step.

</details>

<details>
<summary><b>Front end</b></summary>

**How did you build the animations without a library?**
One shared `requestAnimationFrame` loop drives everything, and callbacks return `false` to unsubscribe. Scroll scenes turn their progress into a CSS variable (`--p`), smoothed with linear interpolation, and the CSS maps that to `transform` and `opacity`, which the browser can animate cheaply. IntersectionObserver starts things only when they're on screen, the intro uses the Web Animations API, and everything checks `prefers-reduced-motion`.

**How does Bindu's eye tracking work?**
The pointer position is shared across the page. For every mascot on screen (IntersectionObserver tells which), each frame takes the direction from his face to the pointer and eases both pupils up to about 6 px that way with linear interpolation. Far-away pointers get the full offset, close ones less, so he never looks cross-eyed. A timer adds random blinks. On login and signup, typing a password switches him to a pose where he covers his eyes.

**How did you organise the CSS?**
Bootstrap 5 provides the reset, grid and utilities through its Sass variables. Donato's own design system sits on top in partials: tokens (colours, fonts, spacing), base, components, layout, home and pages. Unused Font Awesome and social-button styles were removed, which cut the stylesheet by about a third.

**What did you do for accessibility?**
Reduced-motion support, a skip link, visible focus styles, labels on icon-only buttons, `aria-live` regions for new chat messages and toasts, one `h1` per page, and colour contrast fixes such as the lighter red in the footer. Lighthouse scores 100 for accessibility on most pages.

</details>

<details>
<summary><b>SEO and performance</b></summary>

**How did you make the site SEO friendly?**
Server-rendered pages, a unique title and meta description per page, canonical links built from one `SITE_URL` (so the Render and Vercel copies don't compete), Open Graph and Twitter cards, schema.org structured data on the home page, a sitemap and robots.txt, and `noindex` on private pages. Lighthouse SEO is 100. The last step is outside the code: verifying the site in Google Search Console and submitting the sitemap, so Google crawls it sooner.

**What was the biggest performance win?**
Removing render-blocking third-party CSS. The Google Fonts stylesheet was 556 KB, because the Japanese fonts list hundreds of character slices. Self-hosting only the Latin files, trimming the Devanagari font from 252 KB to 67 KB, preloading the two first-paint fonts and dropping unused jQuery and Bootstrap JS took the home page's mobile LCP from about 5.8 s to 2.5 s.

**Why does the home page score lower on mobile Performance than the other pages?**
Its largest paint is fast (about 2.5 s), but Total Blocking Time is high: a trace with 4× CPU throttling showed the shared animation loop taking about 2 s of the first 8 s, plus about 3 s of style and layout work. The loop starts while the page is still loading, and some of its jobs read element positions every frame. The fixes I'd make next: start the loop after the `load` event, stop it when nothing is moving, skip eye tracking on touch screens, and use `content-visibility: auto` so off-screen sections aren't laid out until they're needed.

**How do you stop users from getting stale CSS after a deploy?**
Static files are cached for a year, so their URLs carry a version (`?v=`) built from the stylesheet's and script's modification times when the server starts. A new build means a new URL, so browsers fetch the new file.

</details>

<details>
<summary><b>DevOps and testing</b></summary>

**How is it deployed?**
On Render, from `render.yaml`: `npm ci && npm run build` compiles the stylesheet, and `node app.js` starts the server. Secrets live in Render's environment settings, and the database is MongoDB Atlas.

**Tell me about a production problem you fixed.**
The live site kept showing an old version after every push. Render's build ran `npm ci`, which refuses to install when `package-lock.json` and `package.json` disagree, and they had drifted months earlier, so every deploy failed quietly while the old one stayed up. Sass was also listed under dev dependencies, which a production install skips, so the CSS build would have failed next. I reproduced Render's exact build in a clean folder, fixed both problems, checked that the app started in production mode, and redeployed. The lesson: run `npm ci` in CI on every push. Our workflow only ran on a `master` branch we didn't use.

**How do you test it?**
Mocha, Chai and Supertest, with mongodb-memory-server providing a real MongoDB in memory, plus ESLint with Airbnb rules. Pages were also checked with headless Chrome screenshots at desktop and phone sizes, and with Lighthouse. The next tests I'd add are route tests for the controllers and socket tests with `socket.io-client`.

</details>

<details>
<summary><b>Behavioural</b></summary>

**What was the hardest bug?**
After the redesign, the home page went blank for about two seconds on first visit. A performance trace showed nothing painting, and the cause was one CSS rule: `.intro { display: none }` was meant for the intro overlay, but the intro also added the class `intro` to the `<html>` element, so the rule hid the whole page. Renaming the root class to `intro-on` fixed it, and a CSS-only fallback now removes the overlay even if JavaScript fails.

**What would you do differently?**
Set up CI on the main branch from day one, add a geospatial index before the data grows, and write route and socket tests alongside the features instead of afterwards.

**How did the team split the work?**
Five people: DevOps (Srajan), front end (Tanmay and Prince) and back end (Adnan and Rahul). Describe your own part with specific examples.

</details>

### What I'd build next

- A `2dsphere` index with `$geoNear`, and pagination for donors and chat history.
- Urgent requests ("2 units of O− needed at AIIMS today") that notify matching donors nearby by push or SMS.
- Phone verification with OTP to stop fake profiles.
- A blood bank directory with opening hours.
- A full Hindi version of the interface.
- An installable app (PWA) that keeps the donor card available offline.

## Roadmap

- [x] Blood type matching, exact and compatible
- [x] Closest-first sorting with distance filters
- [x] Real-time chat with presence, typing and unread counts
- [x] Donation log and eligibility countdown
- [x] SEO: titles, canonical links, sitemap, structured data
- [ ] Geospatial index and pagination
- [ ] Urgent requests with notifications
- [ ] Phone verification
- [ ] Full Hindi interface
- [ ] Privacy policy and terms written for Donato (the current pages come from the starter template)

## Team

| Name | Role |
| --- | --- |
| Srajan | DevOps: keeps Donato deployed, monitored and running |
| Tanmay | Front end: builds the screens you tap through |
| Prince | Front end: makes every page quick on any phone |
| Adnan | Back end: writes the server code behind matching |
| Rahul | Back end: designs the systems that hold it together |

## Credits and license

- Started from [Hackathon Starter](https://github.com/sahat/hackathon-starter) by Sahat Yalkabov (MIT).
- Fonts: Dela Gothic One, Zen Kaku Gothic New, DotGothic16 and Anek Devanagari, under the SIL Open Font License (see `public/fonts`).
- Badges by [Shields.io](https://shields.io).

Released under the [MIT License](LICENSE).

<div align="center">
<sub>रक्तदान महादान · Blood donation is the greatest gift</sub>
</div>
