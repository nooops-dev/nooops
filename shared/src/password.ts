export interface PasswordChecks {
  minLength: boolean;
  upper: boolean;
  lower: boolean;
  number: boolean;
  symbol: boolean;
  noUsername: boolean;
  notCommon: boolean;
}

export interface PasswordEvaluation {
  score: 0 | 1 | 2 | 3 | 4;
  label: "Too short" | "Weak" | "Fair" | "Strong" | "Very strong";
  valid: boolean;
  checks: PasswordChecks;
  feedback: string[];
}

const COMMON_FRAGMENTS = [
  "password",
  "123456",
  "qwerty",
  "letmein",
  "admin",
  "welcome",
  "iloveyou",
  "nooops",
];

/**
 * Evaluates password strength for NoOops vault creation and password resets.
 */
export function evaluatePassword(password: string, username = ""): PasswordEvaluation {
  const lower = password.toLowerCase();
  const cleanUser = username.trim().toLowerCase();

  const checks: PasswordChecks = {
    minLength: password.length >= 12,
    upper: /[A-Z]/.test(password),
    lower: /[a-z]/.test(password),
    number: /[0-9]/.test(password),
    symbol: /[^A-Za-z0-9]/.test(password),
    noUsername: cleanUser.length < 3 || !lower.includes(cleanUser),
    notCommon:
      !COMMON_FRAGMENTS.some((frag) => lower.includes(frag)) &&
      !/(.)\1{3,}/.test(password),
  };

  const feedback: string[] = [];
  if (!checks.minLength) feedback.push("Use at least 12 characters");
  if (!checks.upper) feedback.push("Add an uppercase letter");
  if (!checks.lower) feedback.push("Add a lowercase letter");
  if (!checks.number) feedback.push("Add a number");
  if (!checks.symbol) feedback.push("Add a symbol (e.g. !@#$%)");
  if (!checks.noUsername) feedback.push("Do not include your username");
  if (!checks.notCommon) feedback.push("Avoid common words or repeated characters");

  const valid =
    checks.minLength &&
    checks.upper &&
    checks.lower &&
    checks.number &&
    checks.symbol &&
    checks.noUsername &&
    checks.notCommon;

  let score: 0 | 1 | 2 | 3 | 4 = 0;
  if (password.length === 0 || !checks.minLength) {
    score = password.length >= 8 ? 1 : 0;
  } else {
    const classCount = [checks.upper, checks.lower, checks.number, checks.symbol].filter(
      Boolean,
    ).length;
    if (!checks.notCommon || !checks.noUsername || classCount < 3) {
      score = 1;
    } else if (classCount === 3) {
      score = 2;
    } else if (password.length >= 16) {
      score = 4;
    } else {
      score = 3;
    }
  }

  const labelMap: Record<0 | 1 | 2 | 3 | 4, PasswordEvaluation["label"]> = {
    0: "Too short",
    1: "Weak",
    2: "Fair",
    3: "Strong",
    4: "Very strong",
  };

  return {
    score,
    label: labelMap[score],
    valid,
    checks,
    feedback,
  };
}

export interface BackupPassphraseEvaluation {
  valid: boolean;
  reason?: string;
}

/**
 * Enforces an entropy floor on offline `.nps` backup passphrases so users cannot
 * accidentally replace the generated 12-word EFF passphrase with a weak string
 * like `Password1234`.
 */
export function validateBackupPassphrase(passphrase: string): BackupPassphraseEvaluation {
  if (typeof passphrase !== "string" || passphrase.length < 12) {
    return { valid: false, reason: "Backup passphrase must be at least 12 characters." };
  }
  const distinct = new Set(passphrase).size;
  if (distinct < 8) {
    return {
      valid: false,
      reason: "Backup passphrase needs more character variety (at least 8 distinct characters).",
    };
  }
  if (/(.)\1{3,}/.test(passphrase)) {
    return { valid: false, reason: "Backup passphrase must not contain repeated character runs." };
  }
  const words = passphrase.trim().split(/[\s_-]+/).filter(Boolean);
  if (words.length >= 5 && passphrase.length >= 24) {
    return { valid: true };
  }
  const evalRes = evaluatePassword(passphrase);
  if (!evalRes.valid || passphrase.length < 16) {
    return {
      valid: false,
      reason:
        "Use a multi-word passphrase (5+ words / 24+ characters) or at least 16 characters mixing upper, lower, numbers, and symbols.",
    };
  }
  return { valid: true };
}
