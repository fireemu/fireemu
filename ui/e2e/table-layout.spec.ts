import { expect, test, type Page } from "@playwright/test";
import { resetSession } from "./helpers";

async function expectNoOverflow(page: Page) {
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBe(0);
}

test.beforeEach(async ({ request }) => {
  await resetSession(request);
});

for (const width of [390, 1280]) {
  test(`Storage keeps object names inside the page at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 844 });
    await page.goto("/ui/storage");
    await expect(page.getByTestId("bucket-select")).toHaveValue("demo-app.appspot.com");
    for (const length of [12, 124]) {
      const name = "a".repeat(length - 4) + ".txt";
      await page.getByTestId("upload-input").setInputFiles({
        name,
        mimeType: "text/plain",
        buffer: Buffer.from("test"),
      });
      await page.getByTestId("upload-button").click();
      const row = page.getByTestId(`object-row-${name}`);
      await expect(row).toBeVisible();
      await expectNoOverflow(page);
      const nameCell = row.locator("td").first();
      const nameBtn = nameCell.locator("button");
      const box = await nameCell.boundingBox();
      expect(box?.width ?? 0).toBeGreaterThanOrEqual(180);
      const lineCount = await nameBtn.evaluate((el) => {
        const range = document.createRange();
        range.selectNodeContents(el);
        return new Set(Array.from(range.getClientRects(), (rect) => Math.round(rect.top))).size;
      });
      if (length === 12) expect(lineCount).toBe(1);
      else expect(lineCount).toBeGreaterThan(1);
    }
  });

  test(`Functions keeps names, URLs and headings readable at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 844 });
    await page.goto("/ui/functions");
    const table = page.getByTestId("function-table");
    const row = page.getByTestId("function-row-echo");
    await expect(row).toContainText("http://");
    await expectNoOverflow(page);
    for (const cells of [
      table.locator("th:not(.sticky-actions)"),
      row.locator("td").first(),
      row.getByText(/^http:\/\//),
    ]) {
      for (const cell of await cells.all()) {
        expect(
          await cell.evaluate((el) => {
            const range = document.createRange();
            range.selectNodeContents(el);
            return new Set(Array.from(range.getClientRects(), (rect) => rect.top)).size;
          }),
        ).toBe(1);
      }
    }
    if (width === 390) {
      expect(
        await table.evaluate((el) => {
          const container = el.parentElement!;
          container.scrollLeft = 100;
          return container.scrollLeft;
        }),
      ).toBeGreaterThan(0);
    }
  });
}
