import { expect, test } from "@playwright/test";
import { gotoApp } from "./helpers";

test.describe("Hosting", () => {
  test("is reachable from the navigation and says when no site is served", async ({ page }) => {
    await gotoApp(page, "/");
    await page.getByRole("link", { name: "Hosting" }).click();
    await expect(page.getByRole("heading", { name: "Hosting", exact: true })).toBeVisible();
    // The smoke project has no hosting block, so the page says so instead of showing an empty site.
    await expect(page.getByTestId("hosting-not-served")).toContainText("firebase.json");
    await expect(page.getByTestId("hosting-url")).toHaveCount(0);
  });
});

test("contains long Hosting rules at 390px", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.route("**/api/hosting", (route) =>
    route.fulfill({
      json: {
        served: true,
        url: "http://127.0.0.1:5000/",
        publicRoot: "/" + "dist".repeat(80),
        publicExists: true,
        site: {
          public: "dist",
          rewrites: [{ source: "/api/**", function: { functionId: "web", region: "us-central1" } }],
        },
      },
    }),
  );
  await page.goto("/ui/hosting");
  await expect(page.getByTestId("hosting-rewrites")).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(390);
});
