import type { Page } from "playwright-core";
import type { LoginRecipe } from "../vault/writableSecretProvider.js";

export const DEFAULT_USERNAME_SELECTORS = [
  'input[autocomplete="username"]',
  'input[type="email"]',
  'input[name="username"]',
  'input[name="email"]',
  'input[name="login"]',
  'input[id*="user" i]',
  'input[id*="email" i]',
  'input[type="text"]',
] as const;

export const DEFAULT_PASSWORD_SELECTORS = [
  'input[autocomplete="current-password"]',
  'input[type="password"]',
  'input[name="password"]',
] as const;

export const DEFAULT_TOTP_SELECTORS = [
  'input[autocomplete="one-time-code"]',
  'input[name="totp"]',
  'input[name="otp"]',
  'input[name="code"]',
  'input[id*="totp" i]',
  'input[id*="otp" i]',
  'input[id*="mfa" i]',
] as const;

export const DEFAULT_SUBMIT_SELECTORS = [
  'button[type="submit"]',
  'input[type="submit"]',
  'button:has-text("Sign in")',
  'button:has-text("Log in")',
  'button:has-text("Verify")',
  'button:has-text("Continue")',
] as const;

const CHALLENGE_SELECTORS = [
  'iframe[src*="recaptcha" i]',
  'iframe[src*="hcaptcha" i]',
  'iframe[src*="challenges.cloudflare.com" i]',
  '[data-blindkey-challenge]',
  ".g-recaptcha",
  ".h-captcha",
  ".cf-turnstile",
] as const;

const CHALLENGE_TEXT_PATTERN =
  /verify you are human|complete the captcha|security challenge|approve sign[- ]?in on your device/i;

export async function findFirstVisibleSelector(
  page: Page,
  explicitSelector: string | undefined,
  fallbacks: readonly string[],
): Promise<string | undefined> {
  const candidates = explicitSelector
    ? [explicitSelector, ...fallbacks]
    : [...fallbacks];

  for (const selector of candidates) {
    try {
      const loc = page.locator(selector).first();
      if ((await loc.count()) > 0 && (await loc.isVisible())) {
        return selector;
      }
    } catch {
      // ignore invalid or detached selector checks
    }
  }
  return undefined;
}

export async function detectHumanChallenge(page: Page): Promise<boolean> {
  for (const selector of CHALLENGE_SELECTORS) {
    try {
      const loc = page.locator(selector).first();
      if ((await loc.count()) > 0) {
        return true;
      }
    } catch {
      // ignore
    }
  }

  try {
    const bodyText = await page.locator("body").innerText({ timeout: 1000 });
    if (CHALLENGE_TEXT_PATTERN.test(bodyText)) {
      return true;
    }
  } catch {
    // ignore if page is navigating
  }

  return false;
}

export async function isAlreadyLoggedIn(
  page: Page,
  recipe?: LoginRecipe,
): Promise<boolean> {
  if (
    recipe?.logged_in_url_prefix &&
    page.url().startsWith(recipe.logged_in_url_prefix)
  ) {
    return true;
  }

  if (recipe?.logged_in_selector) {
    try {
      const loc = page.locator(recipe.logged_in_selector).first();
      if ((await loc.count()) > 0 && (await loc.isVisible())) {
        return true;
      }
    } catch {
      // ignore
    }
  }

  return false;
}
