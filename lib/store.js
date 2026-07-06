// Tiny JSON-file store. Everything (apps, reports, settings) lives in data/db.json.
const fs = require('fs');
const path = require('path');

const DATA_DIR = path.join(__dirname, '..', 'data');
const DB_PATH = path.join(DATA_DIR, 'db.json');

const DEFAULTS = {
  apps: [],
  settings: {
    anthropicKey: '',
    openaiKey: '',
    googleKey: '',
    provider: 'anthropic',
    anthropicModel: 'claude-opus-4-8',
    openaiModel: 'gpt-5',
    googleModel: 'gemini-2.5-pro'
  }
};

function load() {
  try {
    const raw = JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
    return {
      apps: raw.apps || [],
      settings: { ...DEFAULTS.settings, ...(raw.settings || {}) }
    };
  } catch {
    return JSON.parse(JSON.stringify(DEFAULTS));
  }
}

function save(db) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2));
}

module.exports = { load, save };
