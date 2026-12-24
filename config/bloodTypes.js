/**
 * Blood type reference data shared by controllers and views.
 * Red-cell (whole blood) compatibility. Plasma follows the ABO rule in reverse.
 */
const IDS = ['O-', 'O+', 'A-', 'A+', 'B-', 'B+', 'AB-', 'AB+'];

// recipient -> donor types they can receive red cells from
const RECEIVES_FROM = {
  'O-': ['O-'],
  'O+': ['O-', 'O+'],
  'A-': ['O-', 'A-'],
  'A+': ['O-', 'O+', 'A-', 'A+'],
  'B-': ['O-', 'B-'],
  'B+': ['O-', 'O+', 'B-', 'B+'],
  'AB-': ['O-', 'A-', 'B-', 'AB-'],
  'AB+': IDS.slice()
};

// ABO group -> ABO groups that can receive plasma from it
const PLASMA_TO = {
  O: ['O'],
  A: ['A', 'O'],
  B: ['B', 'O'],
  AB: ['AB', 'A', 'B', 'O']
};

// meter: how easy the type is to find, out of 5
const META = {
  'O-': {
    kicker: 'Universal donor',
    line: 'Fits every body.',
    rarity: 'Rare',
    meter: 2
  },
  'O+': {
    kicker: 'Most common',
    line: 'Gives to every positive.',
    rarity: 'Very common',
    meter: 5
  },
  'A-': {
    kicker: 'Rh negative',
    line: 'Gives to every A and AB.',
    rarity: 'Rare',
    meter: 2
  },
  'A+': {
    kicker: 'Common',
    line: 'Takes from four. Gives to two.',
    rarity: 'Common',
    meter: 4
  },
  'B-': {
    kicker: 'Hard to find',
    line: 'Gives to every B and AB.',
    rarity: 'Rare',
    meter: 1
  },
  'B+': {
    kicker: 'Very common in India',
    line: 'Two out. Four in.',
    rarity: 'Very common',
    meter: 5
  },
  'AB-': {
    kicker: 'Rarest type',
    line: 'Takes from every negative.',
    rarity: 'Rarest',
    meter: 1
  },
  'AB+': {
    kicker: 'Universal recipient',
    line: 'Takes from everyone.',
    rarity: 'Uncommon',
    meter: 3
  }
};

const isValid = (id) => IDS.includes(id);
const abo = (id) => String(id || '').replace(/[+-]/g, '');
// "O-" -> "o-neg", "AB+" -> "ab-pos"
const slug = (id) => (isValid(id) ? `${abo(id).toLowerCase()}-${id.endsWith('+') ? 'pos' : 'neg'}` : '');
// typographic minus for display
const label = (id) => String(id || '').replace('-', '\u2212');

const receivesFrom = (id) => (RECEIVES_FROM[id] ? RECEIVES_FROM[id].slice() : []);
const givesTo = (id) => IDS.filter((recipient) => RECEIVES_FROM[recipient].includes(id));

const list = IDS.map((id, index) => ({
  id,
  no: String(index + 1).padStart(2, '0'),
  label: label(id),
  slug: slug(id),
  abo: abo(id),
  rh: id.endsWith('+') ? 'Positive' : 'Negative',
  givesTo: givesTo(id),
  receivesFrom: receivesFrom(id),
  plasmaTo: PLASMA_TO[abo(id)],
  ...META[id]
}));

const byId = list.reduce((acc, type) => ({ ...acc, [type.id]: type }), {});

module.exports = {
  ids: IDS.slice(),
  list,
  byId,
  isValid,
  slug,
  label,
  givesTo,
  receivesFrom,
  // small payload for client-side widgets
  client: list.map((t) => ({
    id: t.id,
    label: t.label,
    slug: t.slug,
    givesTo: t.givesTo,
    receivesFrom: t.receivesFrom,
    kicker: t.kicker
  }))
};
