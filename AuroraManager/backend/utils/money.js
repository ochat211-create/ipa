'use strict';

/**
 * Pure integer-cent monetary utilities. Zero floating-point arithmetic.
 */
function parseUsdToCents(input) {
  if (typeof input === 'number') {
    if (!Number.isFinite(input) || input < 0) return null;
    input = input.toFixed(2);
  }
  if (typeof input !== 'string') return null;
  const trimmed = input.trim().replace(/^\$/, '');
  if (!/^\d+(?:\.\d{1,2})?$/.test(trimmed)) return null;
  const [dollarsStr, fracStr = ''] = trimmed.split('.');
  const cents = BigInt(dollarsStr) * 100n + BigInt(fracStr.padEnd(2, '0'));
  if (cents > 99999999900n) return null;
  return Number(cents);
}

function formatCentsToUsd(cents) {
  const n = Number(cents || 0);
  const sign = n < 0 ? '-' : '';
  const abs = Math.abs(Math.trunc(n));
  const dollars = Math.floor(abs / 100);
  const rem = String(abs % 100).padStart(2, '0');
  return `${sign}${dollars}.${rem}`;
}

function multiplyCents(unitCents, quantity) {
  if (!Number.isInteger(unitCents) || unitCents < 0) {
    throw new Error('Invalid unit cents');
  }
  if (!Number.isInteger(quantity) || quantity <= 0) {
    throw new Error('Invalid quantity');
  }
  const total = BigInt(unitCents) * BigInt(quantity);
  if (total > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error('Monetary overflow');
  }
  return Number(total);
}

module.exports = {
  parseUsdToCents,
  formatCentsToUsd,
  multiplyCents,
};
