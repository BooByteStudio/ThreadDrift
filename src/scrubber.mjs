// Mandatory pre-index & pre-MCP secret, token, verification-link, and OTP/2FA scrubber (OTP_LEAK_COUNT=0).
// Pure zero-dependency ESM module.

const SECRET_RULES = [
  {
    name: 'pem_private_key',
    re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replace: () => '[REDACTED_KEY]',
  },
  {
    name: 'prompt_injection_directive',
    re: /<\s*important\s*>[\s\S]{0,400}?<\/\s*important\s*>/gi,
    replace: () => '[REDACTED_DIRECTIVE]',
  },
  {
    name: 'stripe_key',
    re: /\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
    replace: () => '[REDACTED_SECRET]',
  },
  {
    name: 'stripe_webhook_secret',
    re: /\bwhsec_[A-Za-z0-9]{16,}\b/g,
    replace: () => '[REDACTED_SECRET]',
  },
  {
    name: 'resend_key',
    re: /\bre_[A-Za-z0-9_]{16,}\b/g,
    replace: () => '[REDACTED_SECRET]',
  },
  {
    name: 'openrouter_key',
    re: /\bsk-or-v1-[A-Za-z0-9]{20,}\b/g,
    replace: () => '[REDACTED_SECRET]',
  },
  {
    name: 'huggingface_token',
    re: /\bhf_[A-Za-z0-9]{20,}\b/g,
    replace: () => '[REDACTED_SECRET]',
  },
  {
    name: 'github_token',
    re: /\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
    replace: () => '[REDACTED_SECRET]',
  },
  {
    name: 'anthropic_or_openai_key',
    re: /\b(?:sk-ant-[A-Za-z0-9\-_]{16,}|sk-proj-[A-Za-z0-9\-_]{16,}|sk-[A-Za-z0-9]{32,})\b/g,
    replace: () => '[REDACTED_SECRET]',
  },
  {
    name: 'google_api_key',
    re: /\bAIza[0-9A-Za-z\-_]{28,}\b/g,
    replace: () => '[REDACTED_SECRET]',
  },
  {
    name: 'aws_access_key',
    re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    replace: () => '[REDACTED_SECRET]',
  },
  {
    name: 'slack_token',
    re: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/g,
    replace: () => '[REDACTED_SECRET]',
  },
  {
    name: 'npm_token',
    re: /\bnpm_[A-Za-z0-9]{20,}\b/g,
    replace: () => '[REDACTED_SECRET]',
  },
  {
    name: 'meta_access_token',
    re: /\bEAA[A-Za-z0-9]{20,}\b/g,
    replace: () => '[REDACTED_SECRET]',
  },
  {
    name: 'oauth_bearer_or_basic',
    re: /\b(?:ya29\.[0-9A-Za-z\-_]{20,}|(?:Bearer|Basic)\s+[A-Za-z0-9\-._~+/]{8,}=*)/gi,
    replace: () => '[REDACTED_AUTH]',
  },
  {
    name: 'bare_jwt',
    re: /(?:(?<=%(?:25){0,3}3[dD])|\b)eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/gi,
    replace: () => '[REDACTED_JWT]',
  },
  {
    name: 'verify_link',
    re: /(?:https?|wss?|rediss?|amqps?):\/\/[^\s"'<>)]+(?:verify|confirm|magic[-_]?link|reset[-_]?password|\/reset(?:[/?#]|$)|auth[-_]?code|one[-_]?time|signin[-_]?token|(?:[?&#]|%(?:25){0,3}3[fF]|%(?:25){0,3}26)[A-Za-z0-9_.-]*(?:(?:token|code|sig|signature|key|secret|password|passwd|session)(?:=|%(?:25){0,3}3[dD])[A-Za-z0-9\-._~+/=%]{6,}|(?:redirect(?:_uri)?|next|url)(?:=|%(?:25){0,3}3[dD])(?:https?(?::|%(?:25){0,3}3[aA])|\/\/|%(?:25){0,3}2[fF]%(?:25){0,3}2[fF])))[^\s"'<>)]*/gi,
    replace: () => '[REDACTED_LINK]',
  },
  {
    name: 'tracking_redirect_link',
    re: /https?:\/\/(?:[^\s"'<>)/]*\.(?:sendgrid\.net|awstrack\.me|pstmrk\.it|mandrillapp\.com|list-manage\.com|sparkpostmail\.com)|(?:email\.mg|mail\.mg|click|links|trk|track|url\d*)\.[a-z0-9.-]+\.[a-z]{2,})\/[^\s"'<>)]+/gi,
    replace: () => '[REDACTED_LINK]',
  },
  {
    name: 'url_userinfo',
    re: /\b((?:https?|wss?|postgres(?:ql)?|mysql|rediss?|mongodb(?:\+srv)?|amqps?|ftp|ssh):\/\/)([^\s/@"'<>]*:[^\s/@"'<>]+)(@)/gi,
    replace: (_m, scheme, _creds, at) => `${scheme}[REDACTED_CREDENTIALS]${at}`,
  },
  {
    name: 'encoded_token_param',
    re: /(\b(?:access_token|refresh_token|id_token|client_secret|auth_token|api_key|token|password|passwd|secret)%(?:25){0,3}3[dD])([A-Za-z0-9\-._~+/=%]{6,})/gi,
    replace: (_m, prefix) => `${prefix}[REDACTED_SECRET]`,
  },
  {
    name: 'cli_flag_secret',
    re: /((?:^|[\s"'`(,;])--(?:access[-_]?token|refresh[-_]?token|auth[-_]?token|api[-_]?key|apikey|client[-_]?secret|webhook[-_]?secret|secret[-_]?key|secret|token|password|passwd|bearer)(?:=|\s+)["']?)(?!\[REDACTED)(?!-{1,2}[A-Za-z])([^\s"'`),;]{5,})(["']?)/gi,
    replace: (_m, prefix, _val, suffix) => `${prefix}[REDACTED_SECRET]${suffix}`,
  },
  {
    name: 'generic_env_secret',
    re: /((?:^|[\s"'`(,;])(?:[A-Z0-9_]*?(?:API_KEY|ACCESS_TOKEN|REFRESH_TOKEN|CLIENT_SECRET|PRIVATE_KEY|SECRET_KEY|AUTH_TOKEN|SIGNING_SECRET|WEBHOOK_SECRET|GITHUB_TOKEN|NPM_TOKEN|OPENAI_KEY|RESEND_KEY))\s*[=:]\s*["']?|(?:^|[\s"'`(,;])TOKEN\s*=\s*["']?)([^\s"'`),;]{8,})(["']?)/gi,
    replace: (_m, prefix, _val, suffix) => `${prefix}[REDACTED_SECRET]${suffix}`,
  },
  {
    name: 'generic_password',
    re: /((?:^|[\s"'`(,;])(?:[A-Z0-9_]*?(?:PASSWORD|PASSWD|DB_PASS|SECRET))\s*[=:]\s*["']?)([^\s"'`),;]{5,})(["']?)/gi,
    replace: (_m, prefix, _val, suffix) => `${prefix}[REDACTED_SECRET]${suffix}`,
  },
  {
    name: 'html_entity_otp',
    re: /(\b(?:otp|2fa|mfa|pin|passcode|totp|verification\s+code|security\s+code|login\s+code|one[- ]?time\s+code|your\s+code(?:\s+is)?)\b[^\d&\n]{0,20})(?:&#(?:0*(?:4[89]|5[0-7])|x0*3[0-9]);[\s-]*){4,8}/gi,
    replace: (_m, prefix) => `${prefix}[REDACTED_OTP]`,
  },
  {
    name: 'zwsp_otp',
    re: /(?<![A-Za-z0-9])(?:G[\u00AD\u034F\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]*[-\s][\u00AD\u034F\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]*)?(?=[\d\-\s]{1,12}[\u00AD\u034F\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]+[\d\-\s])\d(?:[\u00AD\u034F\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]*\d)*(?:(?:[\u00AD\u034F\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]*[-\s][\u00AD\u034F\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]*\d(?:[\u00AD\u034F\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]*\d)*){1,5}|(?:[\u00AD\u034F\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]*\d){3,7})(?!\d)/gi,
    replace: (m) => {
      const digits = m.replace(/[^\d]/g, '');
      if (digits.length < 4 || digits.length > 8) return m;
      return '[REDACTED_OTP]';
    },
  },
  {
    name: 'google_g_otp',
    re: /\bG[-\s](?:\d{3}-\d{3}|\d{6})\b/gi,
    replace: () => '[REDACTED_OTP]',
  },
  {
    name: 'code_hyphen_otp',
    re: /(\b(?:code|otp|2fa|mfa|pin|passcode|totp)\s*(?:is\s*)?[:=\-]?\s*["']?)(?:[A-Za-z]{1,4}-)?\d{3}-\d{3}\b(["']?)/gi,
    replace: (_m, prefix, suffix) => `${prefix}[REDACTED_OTP]${suffix}`,
  },
  {
    name: 'otp_label_direct',
    re: /(\b(?:otp|2fa|mfa|pin|passcode|totp)\b\s*(?:is|code\s+is|code|number)?\s*[:=\-]?\s*["']?)(?:[A-Za-z]{1,4}-)?(?:(?:\d\s+){5}\d|\d{2}\s+\d{2}\s+\d{2}|\d{3}[-\s]\d{3}|\d{4,8})\b(["']?)/gi,
    replace: (_m, prefix, suffix) => `${prefix}[REDACTED_OTP]${suffix}`,
  },
  {
    name: 'otp_code',
    re: /(\b(?:verification|security|login|sign[- ]?in|one[- ]?time|2fa|mfa|passcode|otp|auth(?:entication)?|confirm(?:ation)?)\s+(?:code|pin|number|token)\b[^\d\n\uFF10-\uFF19]{0,28}["']?)(?:[A-Za-z]{1,4}-)?(?:(?:[\d\uFF10-\uFF19]\s+){5}[\d\uFF10-\uFF19]|[\d\uFF10-\uFF19]{2}\s+[\d\uFF10-\uFF19]{2}\s+[\d\uFF10-\uFF19]{2}|[\d\uFF10-\uFF19]{3}[-\s][\d\uFF10-\uFF19]{3}|[\d\uFF10-\uFF19]{4,8})(?![\d\uFF10-\uFF19])(["']?)/gi,
    replace: (_m, prefix, suffix) => `${prefix}[REDACTED_OTP]${suffix}`,
  },
  {
    name: 'short_code_phrase',
    re: /(\byour\s+(?:[\w-]+\s+)?code(?:\s+is)?\s*(?:[:=\-]\s*|\s+)["']?)(?:[A-Za-z]{1,4}-)?(?:(?:[\d\uFF10-\uFF19]\s+){5}[\d\uFF10-\uFF19]|[\d\uFF10-\uFF19]{2}\s+[\d\uFF10-\uFF19]{2}\s+[\d\uFF10-\uFF19]{2}|[\d\uFF10-\uFF19]{3}[-\s][\d\uFF10-\uFF19]{3}|[\d\uFF10-\uFF19]{4,8})(?![\d\uFF10-\uFF19])(["']?)/gi,
    replace: (_m, prefix, suffix) => `${prefix}[REDACTED_OTP]${suffix}`,
  },
];

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const DOS_DEVICE_RE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;

export function createScrubStats() {
  return { total: 0, byType: {} };
}

export function scrubText(input, { stats = null, redactEmails = true } = {}) {
  let out = String(input ?? '').replace(/\0/g, '');
  if (!out) return '';

  for (const rule of SECRET_RULES) {
    out = out.replace(rule.re, (...args) => {
      if (stats) {
        stats.total += 1;
        stats.byType[rule.name] = (stats.byType[rule.name] || 0) + 1;
      }
      return rule.replace(...args);
    });
  }

  if (redactEmails) {
    out = out.replace(EMAIL_RE, () => {
      if (stats) {
        stats.total += 1;
        stats.byType.email = (stats.byType.email || 0) + 1;
      }
      return '[REDACTED_EMAIL]';
    });
  }

  return out;
}

export function stripPlatformBoilerplate(input) {
  return String(input ?? '')
    .replace(/<ADDITIONAL_METADATA>[\s\S]*?<\/ADDITIONAL_METADATA>/gi, ' ')
    .replace(/<CONTEXT_SUMMARY>[\s\S]*?<\/CONTEXT_SUMMARY>/gi, ' ')
    .replace(/<\/?USER_REQUEST>/gi, ' ')
    .replace(/\[Attachment[^\]]*\]/gi, ' ')
    .replace(/\b20\d{2}-\d{2}-\d{2}(?:T\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)?\b/gi, ' ')
    .replace(/\b(?:agent-tab-\d+|browser__\d+_\d+|media_\d+_[a-f0-9]+)\b/gi, ' ');
}

export function isUnsafePath(filePath) {
  const s = String(filePath || '');
  if (!s || s.includes('\0')) return true;
  if (/(?:%2e%2e|\.\.%2f|\.\.%5c)/i.test(s)) return true;
  // Block Win32/NT device namespaces (\??\, \\?\, \\.\) and UNC network paths (\\server\share or //server/share)
  if (/^\\+\?\?\\/.test(s) || /^\\\\[?.]\\/.test(s) || /^\\\\/.test(s) || /^\/\//.test(s)) return true;
  // Block NTFS Alternate Data Streams (colon after optional drive letter prefix like C:\)
  const afterDrive = s.replace(/^[A-Za-z]:[\\/]/, '');
  if (afterDrive.includes(':')) return true;

  // Validate individual path segments against traversal (..), Windows trailing dot/space, and reserved DOS device names
  const segments = afterDrive.split(/[\\/]+/).filter(Boolean);
  for (const seg of segments) {
    if (seg === '.') continue;
    if (seg === '..') return true;
    if (/[.\s]$/.test(seg)) return true;
    if (DOS_DEVICE_RE.test(seg)) return true;
  }
  return false;
}
