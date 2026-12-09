/**
 * The attack lab cracker's wordlist (S23). Its own module so the page can name the victims'
 * passwords without importing the cracker (bcryptjs and the WASM stay in the worker's chunk).
 */

/**
 * The cracker's wordlist: common passwords of the kind found at the top of every leaked-password
 * list. Small on purpose, so a demo run takes seconds; real attackers use billions.
 */
export const WORDLIST: readonly string[] = [
  "123456",
  "password",
  "123456789",
  "qwerty",
  "12345678",
  "111111",
  "iloveyou",
  "abc123",
  "sunshine",
  "princess",
  "letmein",
  "monkey",
  "football",
  "dragon",
  "baseball",
  "welcome",
  "shadow",
  "master",
  "superman",
  "trustno1",
  "password1",
  "qwerty123",
  "hello123",
  "starwars",
  "whatever",
];

/**
 * Two passwords from {@link WORDLIST} that the lab's victim accounts use. The register page's
 * policy (SPEC §12.1) would refuse both; the lab's clients skip that check on purpose (D-084).
 */
export const WEAK_VICTIM_PASSWORDS: readonly [string, string] = ["sunshine", "trustno1"];
