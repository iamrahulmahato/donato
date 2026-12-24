/**
 * Site details for search engines and link previews: page titles, meta descriptions,
 * canonical links, Open Graph / Twitter cards, structured data, sitemap.xml and robots.txt.
 *
 * SITE_URL is the public address of the site. Every canonical link and the sitemap use it,
 * so search engines treat the Render and Vercel copies as one site. Set it when the domain changes.
 */
const DEFAULT_SITE_URL = 'https://donato-ae8q.onrender.com';

const url = String(process.env.SITE_URL || DEFAULT_SITE_URL).trim().replace(/\/+$/, '');
const name = 'Donato';
const tagline = 'Find blood donors near you';
const description = 'Donato matches you with blood donors of your type, closest first. '
  + 'Check if you can donate today and chat before you meet at a blood bank.';

// Public pages listed in sitemap.xml. Pages behind a login are left out on purpose.
const sitemapPaths = ['/', '/donors', '/about', '/signup', '/login'];

// robots.txt: private pages, one-time links and JSON endpoints stay out of search engines.
const disallow = ['/account', '/chat', '/messages', '/api/', '/logout', '/forgot', '/reset/'];

// schema.org data for the home page. Google reads the WebSite name for the site name in results.
const structuredData = JSON.stringify({
  '@context': 'https://schema.org',
  '@graph': [
    {
      '@type': 'Organization',
      '@id': `${url}/#organization`,
      name,
      url: `${url}/`,
      logo: `${url}/logo.png`,
      description
    },
    {
      '@type': 'WebSite',
      '@id': `${url}/#website`,
      name,
      alternateName: 'Donato blood donor finder',
      url: `${url}/`,
      description,
      inLanguage: 'en-IN',
      publisher: { '@id': `${url}/#organization` }
    }
  ]
}).replace(/</g, '\\u003c'); // safe inside a <script> tag

function robotsTxt() {
  return [
    'User-agent: *',
    ...disallow.map((path) => `Disallow: ${path}`),
    '',
    `Sitemap: ${url}/sitemap.xml`,
    ''
  ].join('\n');
}

function sitemapXml() {
  const urls = sitemapPaths.map((path) => `  <url><loc>${url}${path}</loc></url>`);
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ...urls,
    '</urlset>',
    ''
  ].join('\n');
}

// Canonical address of a request: the public site URL plus the path, without the query string.
const canonical = (path) => `${url}${path === '/' ? '/' : String(path).replace(/\/+$/, '')}`;

module.exports = {
  url,
  name,
  tagline,
  description,
  locale: 'en_IN',
  ogImage: `${url}/og-image.png`,
  ogImageAlt: 'Bindu, the Donato blood-drop mascot, waving next to the words: Find blood donors near you.',
  structuredData,
  robotsTxt,
  sitemapXml,
  canonical
};
