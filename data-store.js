const { BloomFilter } = require('bloomfilter');
const crypto = require('crypto');

const REDIS_ENABLED = process.env.REDIS_ENABLED !== '0';

class SlowDatabase {
  constructor() {
    this.users = new Map();
    this.simulatedLatencyMs = 200;
  }

  _sleep(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
  }

  async getUserByUsername(username) {
    await this._sleep(this.simulatedLatencyMs);
    return this.users.get(username) || null;
  }

  async getUserByCredentialId(credentialIdBase64) {
    await this._sleep(this.simulatedLatencyMs);
    for (const user of this.users.values()) {
      if (user.credentialIDBase64 === credentialIdBase64) {
        return user;
      }
    }
    return null;
  }

  async saveUser(user) {
    await this._sleep(this.simulatedLatencyMs);
    this.users.set(user.name, user);
    return user;
  }

  async updateCounter(username, newCounter) {
    await this._sleep(this.simulatedLatencyMs);
    const user = this.users.get(username);
    if (user) {
      user.counter = newCounter;
      this.users.set(username, user);
    }
    return user;
  }

  getAllUsernames() {
    return Array.from(this.users.keys());
  }
}

class RedisCache {
  constructor() {
    this.enabled = false;
    this.client = null;
    this.inMemoryFallback = new Map();
    this.TTL_MS = 30 * 60 * 1000;
  }

  async init() {
    if (!REDIS_ENABLED) {
      console.log('  [Cache] Redis disabled, using in-memory LRU fallback');
      this.enabled = true;
      return;
    }
    try {
      const Redis = require('ioredis');
      this.client = new Redis({
        host: process.env.REDIS_HOST || '127.0.0.1',
        port: parseInt(process.env.REDIS_PORT || '6379'),
        lazyConnect: true,
        connectTimeout: 2000,
        maxRetriesPerRequest: 1,
      });
      this.client.on('error', (err) => {
        console.warn(`  [Cache] Redis error, falling back to in-memory: ${err.message}`);
        this.client = null;
      });
      await this.client.connect();
      this.enabled = true;
      console.log('  [Cache] Redis connected');
    } catch (err) {
      console.warn(`  [Cache] Redis unavailable (${err.message}), using in-memory fallback`);
      this.client = null;
      this.enabled = true;
    }
  }

  _credentialKey(credentialIdBase64) {
    return `cred:${credentialIdBase64}`;
  }

  _userKey(username) {
    return `user:${username}`;
  }

  async getCredential(credentialIdBase64) {
    if (!this.enabled) return null;
    const key = this._credentialKey(credentialIdBase64);
    if (this.client) {
      const raw = await this.client.get(key);
      if (!raw) return null;
      try {
        const parsed = JSON.parse(raw);
        parsed.credentialPublicKey = Buffer.from(parsed.credentialPublicKey, 'base64');
        parsed.credentialID = Buffer.from(parsed.credentialID, 'base64');
        return parsed;
      } catch { return null; }
    }
    const entry = this.inMemoryFallback.get(key);
    if (!entry) return null;
    if (Date.now() > entry.expiresAt) {
      this.inMemoryFallback.delete(key);
      return null;
    }
    return entry.data;
  }

  async setCredential(credentialIdBase64, user) {
    if (!this.enabled) return;
    const toSerialize = {
      id: user.id,
      name: user.name,
      credentialID: user.credentialID.toString('base64'),
      credentialIDBase64: user.credentialIDBase64,
      credentialPublicKey: user.credentialPublicKey.toString('base64'),
      counter: user.counter,
    };
    const key = this._credentialKey(credentialIdBase64);
    const serialized = JSON.stringify(toSerialize);
    if (this.client) {
      await this.client.setex(key, Math.floor(this.TTL_MS / 1000), serialized);
    } else {
      this.inMemoryFallback.set(key, {
        data: {
          ...toSerialize,
          credentialID: user.credentialID,
          credentialPublicKey: user.credentialPublicKey,
        },
        expiresAt: Date.now() + this.TTL_MS,
      });
    }
  }

  async invalidateCredential(credentialIdBase64) {
    if (!this.enabled) return;
    const key = this._credentialKey(credentialIdBase64);
    if (this.client) {
      await this.client.del(key);
    } else {
      this.inMemoryFallback.delete(key);
    }
  }
}

class CredentialBloomFilter {
  constructor(expectedItems = 100000, falsePositiveRate = 0.001) {
    const numBits = Math.ceil(-(expectedItems * Math.log(falsePositiveRate)) / (Math.log(2) ** 2));
    const numHashes = Math.round((numBits / expectedItems) * Math.log(2));
    this.bloom = new BloomFilter(numBits, numHashes);
    this._expectedItems = expectedItems;
    this._numHashes = numHashes;
  }

  add(credentialIdBase64) {
    this.bloom.add(credentialIdBase64);
  }

  mightContain(credentialIdBase64) {
    return this.bloom.test(credentialIdBase64);
  }

  getStats() {
    return {
      expectedItems: this._expectedItems,
      numHashes: this._numHashes,
      falsePositiveRate: 0.001,
    };
  }
}

class HighAvailabilityDataStore {
  constructor() {
    this.db = new SlowDatabase();
    this.cache = new RedisCache();
    this.bloom = new CredentialBloomFilter(100000, 0.001);
    this.stats = {
      cacheHits: 0,
      cacheMisses: 0,
      bloomHits: 0,
      bloomRejections: 0,
      dbQueries: 0,
    };
  }

  async init() {
    await this.cache.init();
    console.log(`  [Bloom] Initialized with expected=${this.bloom._expectedItems}, k=${this.bloom._numHashes} hashes`);
  }

  async getUserByUsername(username) {
    return this.db.getUserByUsername(username);
  }

  async getUserByCredentialId(credentialIdBase64) {
    this.stats.dbQueries++;
    if (!this.bloom.mightContain(credentialIdBase64)) {
      this.stats.bloomRejections++;
      return null;
    }
    this.stats.bloomHits++;

    const cached = await this.cache.getCredential(credentialIdBase64);
    if (cached) {
      this.stats.cacheHits++;
      return cached;
    }
    this.stats.cacheMisses++;

    const user = await this.db.getUserByCredentialId(credentialIdBase64);
    if (user) {
      await this.cache.setCredential(credentialIdBase64, user);
    }
    return user;
  }

  async saveUser(user) {
    const saved = await this.db.saveUser(user);
    this.bloom.add(saved.credentialIDBase64);
    await this.cache.setCredential(saved.credentialIDBase64, saved);
    return saved;
  }

  async updateCounter(username, credentialIdBase64, newCounter) {
    const updated = await this.db.updateCounter(username, newCounter);
    if (updated) {
      await this.cache.invalidateCredential(credentialIdBase64);
      await this.cache.setCredential(credentialIdBase64, updated);
    }
    return updated;
  }

  getAllUsernames() {
    return this.db.getAllUsernames();
  }

  getStats() {
    const total = this.stats.cacheHits + this.stats.cacheMisses;
    return {
      ...this.stats,
      cacheHitRate: total > 0 ? `${(this.stats.cacheHits / total * 100).toFixed(1)}%` : '0%',
      bloomRejectionRate: (this.stats.bloomRejections + this.stats.bloomHits) > 0
        ? `${(this.stats.bloomRejections / (this.stats.bloomRejections + this.stats.bloomHits) * 100).toFixed(1)}%`
        : '0%',
    };
  }
}

module.exports = {
  SlowDatabase,
  RedisCache,
  CredentialBloomFilter,
  HighAvailabilityDataStore,
};
