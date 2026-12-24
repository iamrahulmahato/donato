<div align="center">

<img src="docs/assets/donato-logo.svg" width="760" alt="Donato logo: Bindu, a cartoon blood drop, blinks and waves next to the word DONATO">

### Find blood donors near you. Match by blood type, see who is closest, and chat before you meet at a blood bank.

[![Live site](https://img.shields.io/badge/live-donato--ae8q.onrender.com-DB3024?style=flat-square)](https://donato-ae8q.onrender.com)
![Node.js 18+](https://img.shields.io/badge/Node.js-18%2B-339933?style=flat-square&logo=nodedotjs&logoColor=white)
![Express 4](https://img.shields.io/badge/Express-4-000000?style=flat-square&logo=express&logoColor=white)
![MongoDB](https://img.shields.io/badge/MongoDB-Mongoose_7-47A248?style=flat-square&logo=mongodb&logoColor=white)
![Socket.IO 4](https://img.shields.io/badge/Socket.IO-4-010101?style=flat-square&logo=socketdotio&logoColor=white)
![Pug 3](https://img.shields.io/badge/Pug-3-A86454?style=flat-square&logo=pug&logoColor=white)
[![MIT license](https://img.shields.io/badge/license-MIT-191A2C?style=flat-square)](LICENSE)

**[Open the live site](https://donato-ae8q.onrender.com)** · [Features](#features) · [Run it locally](#getting-started) · [How it works](#how-it-works) · [API](#routes-api-and-socket-events)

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
- [Deployment](#deployment)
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
- **Scroll scenes in plain JavaScript.** A first-visit intro, a pinned sideways rail through the blood types, a word-by-word manifesto on the About page, and stat counters that count up as they come into view.
- **Reduced motion respected.** With the system setting on, there is no intro and no pinned scrolling, and everything is visible straight away.
- **Accessible.** A skip link, visible focus styles, labels on icon-only buttons, `aria-live` regions for new chat messages and toasts, one `h1` per page, and WCAG AA colour contrast. The one exception is the About page manifesto, where words stay faded until you scroll to them.
- **Hindi next to English.** Devanagari labels such as रक्तदान (blood donation) give the site its own voice.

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
5. Flash messages and view locals are set, including the page's canonical URL.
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
│   └── site.js              public site URL, canonical links, sitemap.xml, robots.txt, structured data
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

## Deployment

The live site runs on **Render** using `render.yaml`:

- **Build:** `npm ci && npm run build` (installs from the lock file and compiles the stylesheet)
- **Start:** `node app.js`
- **Environment:** `NODE_ENV=production`, `MONGODB_URI` (MongoDB Atlas) and `SESSION_SECRET`, set in the Render dashboard

`npm ci` stops if `package-lock.json` doesn't match `package.json`. After changing dependencies, run `npm install` and commit both files.

On Render's free plan the service sleeps when idle, so the first visit after a quiet spell can take about a minute. A paid instance avoids that.

`vercel.json` is also in the repo. Vercel runs the app as serverless functions, which can't hold WebSocket connections, so `chat.js` doesn't start there (`VERCEL` is set) and real-time chat only works on Render.

## Roadmap

- [x] Blood type matching, exact and compatible
- [x] Closest-first sorting with distance filters
- [x] Real-time chat with presence, typing and unread counts
- [x] Donation log and eligibility countdown
- [ ] Geospatial index and pagination
- [ ] Urgent requests with notifications
- [ ] Phone verification
- [ ] Full Hindi interface
- [ ] Blood bank directory with opening hours
- [ ] Installable app (PWA) that keeps the donor card available offline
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
