import { expect, test } from "@playwright/test";

const FIXTURE = "http://localhost:8796";

test.describe("checking a link", () => {
  test("flags a cloaked brand-phishing page with evidence", async ({ page }) => {
    await page.goto("/");
    await page.getByLabel("Link").fill(`${FIXTURE}/go`);
    await page.getByRole("button", { name: "Check", exact: true }).click();

    await expect(page.getByRole("heading", { level: 1, name: "Dangerous" })).toBeVisible({ timeout: 20_000 });
    await expect(page.getByText("Fake PayPal sign-in page").first()).toBeVisible();
    await expect(page.getByText("Login form hidden from security scanners").first()).toBeVisible();
    await expect(page.getByText("Sends data to a Telegram bot").first()).toBeVisible();

    // The analysed link is shown defanged and is never clickable.
    await expect(page.getByText("hxxp://localhost:8796/go").first()).toBeVisible();
    await expect(page.locator(`a[href^="${FIXTURE}"]`)).toHaveCount(0);
  });

  test("rates an ordinary page as no threats found", async ({ page }) => {
    await page.goto("/");
    await page.getByLabel("Link").fill(`${FIXTURE}/blog`);
    await page.getByRole("button", { name: "Check", exact: true }).click();
    await expect(page.getByRole("heading", { level: 1, name: "No threats found" })).toBeVisible({ timeout: 20_000 });
  });

  test("analyses a pasted scam message without a link", async ({ page }) => {
    await page.goto("/");
    await page.getByLabel("Or paste the message (optional)").fill("To verify you are human press Windows + R, then Ctrl+V and press Enter.");
    await page.getByRole("button", { name: "Check", exact: true }).click();
    await expect(page.getByRole("heading", { level: 1, name: "Dangerous" })).toBeVisible({ timeout: 20_000 });
    await expect(page.getByText("Tells you to paste a command into Windows Run or a terminal").first()).toBeVisible();
  });

  test("explains what's wrong when nothing was entered", async ({ page }) => {
    await page.goto("/");
    await page.getByRole("button", { name: "Check", exact: true }).click();
    await expect(page.getByRole("heading", { level: 1, name: "Check a suspicious link or message" })).toBeVisible();
    await expect(page.getByText("Enter a link or paste a message to check.")).toBeVisible();
  });
});

test("history lists and searches past checks", async ({ page }) => {
  await page.goto("/#/history");
  await expect(page.getByRole("heading", { level: 1, name: "History" })).toBeVisible();
  await page.getByLabel("Search").fill("8796/go");
  const row = page.locator(".row").filter({ hasText: "hxxp://localhost:8796/go" }).first();
  await expect(row).toBeVisible();
  await expect(row.locator(".row-verdict")).toHaveText("Dangerous");
});

test("an unknown report shows a friendly not-found page", async ({ page }) => {
  await page.goto("/#/analysis/00000000-0000-4000-8000-00000000dead");
  await expect(page.getByRole("heading", { level: 1, name: "Report not found" })).toBeVisible();
});
