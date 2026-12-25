# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The sign-in form of the hotspot, and how a password can cross a page that is not encrypted."""
import hashlib
import secrets
import threading
import time

# A page keeps its challenge while it is not used, so that a phone which looks at the network in the background
# does not take it from the page on the screen.
RENEW, LASTS = 1800, 3600
MOST = 4096

NAME = ('<p><label>Username <input name="username" required autocomplete="username" maxlength="63"></label></p>')
FORM = '<form action="/login" method="post">' + NAME + ('<p><label>Password <input type="password" {} autocomplete="current-password" '
       'required maxlength="128"></label></p><button{}>Sign in</button></form>')
TRIAL = '<form action="/trial" method="post"><button name="trial" value="yes">Try without an account</button></form>'
# Browsers have no MD5 of their own (RFC 1321).
SCRIPT = """
const turn = (word, by) => word << by | word >>> 32 - by;
function md5(bytes) {
  const turns = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21], size = bytes.length;
  const words = new Uint32Array((size + 8 >> 6) + 1 << 4);
  bytes.forEach((byte, at) => { words[at >> 2] |= byte << at % 4 * 8; });
  words[size >> 2] |= 128 << size % 4 * 8;
  words[words.length - 2] = size * 8;
  let state = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
  for (let block = 0; block < words.length; block += 16) {
    let [a, b, c, d] = state;
    for (let step = 0; step < 64; step++) {
      const round = step >> 4;
      const mixed = [b & c | ~b & d, d & b | ~d & c, b ^ c ^ d, c ^ (b | ~d)][round];
      const word = words[block + [step, 5 * step + 1, 3 * step + 5, 7 * step][round] % 16];
      const sum = a + mixed + word + Math.floor(Math.abs(Math.sin(step + 1)) * 2 ** 32) | 0;
      [a, d, c, b] = [d, c, b, b + turn(sum, turns[round * 4 + step % 4]) | 0];
    }
    state = [a, b, c, d].map((word, at) => word + state[at] | 0);
  }
  return state.map(word => [0, 8, 16, 24].map(by => (word >>> by & 255).toString(16).padStart(2, "0")).join("")).join("");
}
const form = document.forms[0], typed = form.querySelector("[type=password]"), answer = document.createElement("input");
answer.type = "hidden";
answer.name = "password";
typed.removeAttribute("name");
form.append(answer);
form.querySelector("button").disabled = false;
form.addEventListener("submit", () => {
  answer.value = md5([chapId, ...new TextEncoder().encode(typed.value), ...chapChallenge]);
});
"""


class Challenges:
    """What each guest has to answer. A challenge serves one attempt."""

    def __init__(self):
        self.lock, self.open = threading.Lock(), {}

    def give(self, guest):
        now = time.monotonic()
        with self.lock:
            known = self.open.get(guest)
            if known is None or now - known[2] >= RENEW:
                if len(self.open) >= MOST:
                    self.open = {key: value for key, value in self.open.items() if now - value[2] < LASTS}
                    if len(self.open) >= MOST:
                        raise ValueError("Too many guests at once")
                known = self.open[guest] = (secrets.randbelow(256), secrets.token_bytes(16), now)
        return known[:2]

    def take(self, guest):
        with self.lock:
            known = self.open.pop(guest, None)
        return known[:2] if known and time.monotonic() - known[2] < LASTS else None


def answer(ident, password, challenge):
    """What a browser answers (RFC 1994): the digest of the number, the password and the challenge."""
    return hashlib.md5(bytes((ident,)) + password.encode() + challenge).digest()


def sign_in(ways, secure, challenge=None):
    """The form for a guest and the word that lets its script run. Without a script only http-pap sends a password."""
    word, form = "", ""
    if challenge and not secure:
        word, plain = secrets.token_urlsafe(16), "http-pap" in ways
        form = FORM.format('name="password"' if plain else "", "" if plain else " disabled")
        if not plain:
            form += "<noscript><p>Turn on scripts for this page. They keep your password from being sent readable.</p></noscript>"
        form += (f'<script nonce="{word}">const chapId = {challenge[0]}, chapChallenge = {list(challenge[1])};' + SCRIPT + "</script>")
    elif secure or "http-pap" in ways:
        form = FORM.format('name="password"', "")
    if "trial" in ways:
        form += TRIAL
    return form or "<p>This network lets in only the devices that it knows.</p>", word
