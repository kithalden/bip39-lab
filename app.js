// bip39-lab — all local, no network.
// pinned esm deps from esm.sh.

import * as bip39 from "https://esm.sh/@scure/bip39@1.2.2";
import { wordlist as english } from "https://esm.sh/@scure/bip39@1.2.2/wordlists/english";
import { HDKey } from "https://esm.sh/@scure/bip32@1.3.3";
import { keccak_256 } from "https://esm.sh/@noble/hashes@1.3.3/sha3";
import { sha256 } from "https://esm.sh/@noble/hashes@1.3.3/sha256";
import { ripemd160 } from "https://esm.sh/@noble/hashes@1.3.3/ripemd160";
import { base58check } from "https://esm.sh/@scure/base@1.1.5";
import * as secp from "https://esm.sh/@noble/secp256k1@2.0.0";

// ---- helpers --------------------------------------------------------

const STRENGTH_BY_WORDS = {
  12: 128,
  15: 160,
  18: 192,
  21: 224,
  24: 256,
};

const bytesToHex = (b) =>
  Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

const normalizeMnemonic = (s) =>
  s.trim().toLowerCase().replace(/\s+/g, " ");

// EIP-55 checksum address from 20-byte address bytes.
function toEip55(addrBytes) {
  const lower = bytesToHex(addrBytes);
  const hash = bytesToHex(keccak_256(new TextEncoder().encode(lower)));
  let out = "0x";
  for (let i = 0; i < lower.length; i++) {
    const ch = lower[i];
    if (ch >= "0" && ch <= "9") {
      out += ch;
    } else {
      out += parseInt(hash[i], 16) >= 8 ? ch.toUpperCase() : ch;
    }
  }
  return out;
}

// derive ethereum address from compressed pubkey.
function ethAddressFromCompressed(compressedPub) {
  // expand to uncompressed (65 bytes, 0x04 || X || Y), drop the 0x04 prefix.
  const point = secp.ProjectivePoint.fromHex(bytesToHex(compressedPub));
  const uncompressed = point.toRawBytes(false); // 65 bytes
  const xy = uncompressed.slice(1); // 64 bytes
  const hashed = keccak_256(xy); // 32 bytes
  const addr = hashed.slice(-20);
  return toEip55(addr);
}

// derive bitcoin p2pkh (mainnet) address from compressed pubkey.
const bs58check = base58check(sha256);
function btcP2pkhFromCompressed(compressedPub) {
  const sha = sha256(compressedPub);
  const hash160 = ripemd160(sha);
  const versioned = new Uint8Array(1 + hash160.length);
  versioned[0] = 0x00; // mainnet p2pkh
  versioned.set(hash160, 1);
  return bs58check.encode(versioned);
}

// ---- state ----------------------------------------------------------

let lastGeneratedMnemonic = "";
let lastValidMnemonic = ""; // currently-valid input from validate box

// ---- generate -------------------------------------------------------

const genMnemonicEl = document.getElementById("genMnemonic");
const genEntropyEl = document.getElementById("genEntropy");
const useGeneratedBtn = document.getElementById("useGeneratedBtn");
const regenBtn = document.getElementById("regenBtn");

let activeWordCount = null;

function generate(words) {
  const strength = STRENGTH_BY_WORDS[words];
  if (!strength) return;
  const mnemonic = bip39.generateMnemonic(english, strength);
  const entropy = bip39.mnemonicToEntropy(mnemonic, english);
  lastGeneratedMnemonic = mnemonic;
  activeWordCount = words;

  genMnemonicEl.textContent = mnemonic;
  genMnemonicEl.classList.remove("empty");
  genEntropyEl.textContent = bytesToHex(entropy);
  genEntropyEl.classList.remove("empty");

  // mark active strength button
  document.querySelectorAll("#strengthBtns button.kbtn[data-words]").forEach((b) => {
    b.classList.toggle("active", Number(b.dataset.words) === words);
  });
}

document.querySelectorAll("#strengthBtns button.kbtn[data-words]").forEach((b) => {
  b.addEventListener("click", () => generate(Number(b.dataset.words)));
});

regenBtn.addEventListener("click", () => {
  if (activeWordCount) generate(activeWordCount);
  else generate(12);
});

useGeneratedBtn.addEventListener("click", () => {
  if (!lastGeneratedMnemonic) return;
  valInput.value = lastGeneratedMnemonic;
  validate();
  valInput.scrollIntoView({ behavior: "smooth", block: "start" });
});

// ---- validate -------------------------------------------------------

const valInput = document.getElementById("valInput");
const valStatus = document.getElementById("valStatus");
const valEntropyEl = document.getElementById("valEntropy");

function validate() {
  const raw = valInput.value;
  if (!raw.trim()) {
    valInput.classList.remove("invalid", "valid");
    valStatus.textContent = "waiting for input.";
    valStatus.className = "status idle";
    valEntropyEl.textContent = "—";
    valEntropyEl.classList.add("empty");
    lastValidMnemonic = "";
    refreshDerivation();
    return;
  }

  const m = normalizeMnemonic(raw);
  const words = m.split(" ");
  const validLengths = [12, 15, 18, 21, 24];

  if (!validLengths.includes(words.length)) {
    valInput.classList.add("invalid");
    valInput.classList.remove("valid");
    valStatus.textContent = `✘ wrong length: got ${words.length} words, need 12 / 15 / 18 / 21 / 24.`;
    valStatus.className = "status err";
    valEntropyEl.textContent = "—";
    valEntropyEl.classList.add("empty");
    lastValidMnemonic = "";
    refreshDerivation();
    return;
  }

  // unknown-word check (gives a nicer message than the generic checksum failure)
  const unknown = words.filter((w) => !english.includes(w));
  if (unknown.length) {
    valInput.classList.add("invalid");
    valInput.classList.remove("valid");
    const sample = unknown.slice(0, 3).join(", ");
    valStatus.textContent = `✘ unknown word${unknown.length > 1 ? "s" : ""}: ${sample}${unknown.length > 3 ? ", ..." : ""}.`;
    valStatus.className = "status err";
    valEntropyEl.textContent = "—";
    valEntropyEl.classList.add("empty");
    lastValidMnemonic = "";
    refreshDerivation();
    return;
  }

  if (!bip39.validateMnemonic(m, english)) {
    valInput.classList.add("invalid");
    valInput.classList.remove("valid");
    valStatus.textContent = "✘ bad checksum (words are all real, but the trailing checksum bits don't match).";
    valStatus.className = "status err";
    valEntropyEl.textContent = "—";
    valEntropyEl.classList.add("empty");
    lastValidMnemonic = "";
    refreshDerivation();
    return;
  }

  // valid
  valInput.classList.add("valid");
  valInput.classList.remove("invalid");
  const ent = bip39.mnemonicToEntropy(m, english);
  valStatus.textContent = `✔ valid ${words.length}-word mnemonic.`;
  valStatus.className = "status ok";
  valEntropyEl.textContent = bytesToHex(ent);
  valEntropyEl.classList.remove("empty");
  lastValidMnemonic = m;
  refreshDerivation();
}

valInput.addEventListener("input", validate);

// ---- derive ---------------------------------------------------------

const passphraseEl = document.getElementById("passphrase");
const derStatus = document.getElementById("derStatus");
const ethTable = document.getElementById("ethTable");
const btcTable = document.getElementById("btcTable");

function refreshDerivation() {
  const ethBody = ethTable.querySelector("tbody");
  const btcBody = btcTable.querySelector("tbody");
  ethBody.innerHTML = "";
  btcBody.innerHTML = "";

  const m = lastValidMnemonic || (bip39.validateMnemonic(normalizeMnemonic(lastGeneratedMnemonic || ""), english) ? normalizeMnemonic(lastGeneratedMnemonic) : "");
  if (!m) {
    derStatus.textContent = "enter a valid mnemonic above.";
    derStatus.className = "status idle";
    ethTable.hidden = true;
    btcTable.hidden = true;
    return;
  }

  let seed;
  try {
    seed = bip39.mnemonicToSeedSync(m, passphraseEl.value || "");
  } catch (err) {
    derStatus.textContent = `✘ failed to derive seed: ${err.message || err}`;
    derStatus.className = "status err";
    ethTable.hidden = true;
    btcTable.hidden = true;
    return;
  }

  let root;
  try {
    root = HDKey.fromMasterSeed(seed);
  } catch (err) {
    derStatus.textContent = `✘ failed to build hd root: ${err.message || err}`;
    derStatus.className = "status err";
    ethTable.hidden = true;
    btcTable.hidden = true;
    return;
  }

  const COUNT = 5;
  let ethOk = true;
  let btcOk = true;

  for (let i = 0; i < COUNT; i++) {
    // ethereum
    try {
      const path = `m/44'/60'/0'/0/${i}`;
      const child = root.derive(path);
      const addr = ethAddressFromCompressed(child.publicKey);
      const tr = document.createElement("tr");
      tr.innerHTML = `<td>${i}</td><td>${addr}</td>`;
      ethBody.appendChild(tr);
    } catch (err) {
      ethOk = false;
      const tr = document.createElement("tr");
      tr.innerHTML = `<td>${i}</td><td style="color:#b00;">err: ${escapeHtml(err.message || String(err))}</td>`;
      ethBody.appendChild(tr);
    }

    // bitcoin
    try {
      const path = `m/44'/0'/0'/0/${i}`;
      const child = root.derive(path);
      const addr = btcP2pkhFromCompressed(child.publicKey);
      const tr = document.createElement("tr");
      tr.innerHTML = `<td>${i}</td><td>${addr}</td>`;
      btcBody.appendChild(tr);
    } catch (err) {
      btcOk = false;
      const tr = document.createElement("tr");
      tr.innerHTML = `<td>${i}</td><td style="color:#b00;">err: ${escapeHtml(err.message || String(err))}</td>`;
      btcBody.appendChild(tr);
    }
  }

  ethTable.hidden = false;
  btcTable.hidden = false;
  if (ethOk && btcOk) {
    derStatus.textContent = "✔ derived first 5 addresses for each path.";
    derStatus.className = "status ok";
  } else {
    derStatus.textContent = "partial: see error rows below.";
    derStatus.className = "status err";
  }
}

function escapeHtml(s) {
  return String(s)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

passphraseEl.addEventListener("input", refreshDerivation);

// ---- bootstrap ------------------------------------------------------

generate(12);
// auto-fill the validate box with the freshly-generated mnemonic so the
// derive section has something to show on first load.
valInput.value = lastGeneratedMnemonic;
validate();
