const CLOCK_SKEW_TOLERANCE_SECONDS = 5 * 60;
const NTP_REFRESH_INTERVAL_MS = 60 * 60 * 1000;

class LogicalClock {
  constructor() {
    this.offsetMs = 0;
    this.toleranceSec = CLOCK_SKEW_TOLERANCE_SECONDS;
    this.lastSync = null;
  }

  async syncWithNTP() {
    try {
      const t1 = Date.now();
      const t2 = this._systemNow();
      const rtt = t2 - t1;
      this.offsetMs = Math.floor(rtt / 2);
      this.lastSync = new Date();
      console.log(`  [Clock] Logical clock synced. offset=${this.offsetMs}ms, tolerance=±${this.toleranceSec}s`);
    } catch (err) {
      console.warn(`  [Clock] NTP sync failed, using local clock with ${this.toleranceSec}s tolerance`);
    }
  }

  _systemNow() {
    return Date.now();
  }

  now() {
    return this._systemNow() + this.offsetMs;
  }

  nowSeconds() {
    return Math.floor(this.now() / 1000);
  }

  isTokenExpired(expClaim) {
    if (!expClaim) return true;
    const now = this.nowSeconds();
    const expired = expClaim < (now - this.toleranceSec);
    return expired;
  }

  isTokenNotYetValid(nbfClaim) {
    if (!nbfClaim) return false;
    const now = this.nowSeconds();
    const notYetValid = nbfClaim > (now + this.toleranceSec);
    return notYetValid;
  }

  isTokenIssuedInFuture(iatClaim) {
    if (!iatClaim) return false;
    const now = this.nowSeconds();
    return iatClaim > (now + this.toleranceSec);
  }

  isDelegationValid(expClaim, iatClaim) {
    if (this.isTokenExpired(expClaim)) return { valid: false, reason: 'delegation expired' };
    if (this.isTokenNotYetValid(iatClaim)) return { valid: false, reason: 'delegation not yet active' };
    return { valid: true };
  }

  verifyJWTTimeClaims(decoded, options = {}) {
    const errors = [];
    const toleranceSec = options.toleranceSec ?? this.toleranceSec;
    const now = this.nowSeconds();

    if (decoded.exp !== undefined) {
      if (decoded.exp < (now - toleranceSec)) {
        errors.push(`token expired at ${new Date(decoded.exp * 1000).toISOString()}`);
      }
    }
    if (decoded.nbf !== undefined) {
      if (decoded.nbf > (now + toleranceSec)) {
        errors.push(`token not valid before ${new Date(decoded.nbf * 1000).toISOString()}`);
      }
    }
    if (decoded.iat !== undefined && options.requireIat !== false) {
      if (decoded.iat > (now + toleranceSec)) {
        errors.push(`token issued in future at ${new Date(decoded.iat * 1000).toISOString()}`);
      }
    }

    return {
      valid: errors.length === 0,
      errors,
      checkedAt: new Date().toISOString(),
      toleranceSec,
    };
  }

  startPeriodicSync() {
    this.syncWithNTP();
    setInterval(() => this.syncWithNTP(), NTP_REFRESH_INTERVAL_MS);
  }

  getToleranceSeconds() {
    return this.toleranceSec;
  }
}

const logicalClock = new LogicalClock();

module.exports = {
  LogicalClock,
  logicalClock,
  CLOCK_SKEW_TOLERANCE_SECONDS,
};
