// A new install: the profile has no subnets yet, as it should, since the
// user chooses their own. Every screen says what to do next, and none shows
// it as a failure.

import { expect, test } from "@playwright/test";
import { action, heading, page, said, scenario, shoot, tab, useApp } from "./fixture";

useApp();

/** Chooses a mode as a pointer does: on its visible label. The radio itself is hidden. */
const chooseTunnel = (name: "Split tunnel" | "Full tunnel") =>
    page.getByRole("radiogroup", { name: "Tunnel" }).locator("label", { hasText: name }).click();

/** Nothing on the screen is styled or marked as a problem or a warning. */
async function noFailureShown(): Promise<void> {
    await expect(page.locator("main .bg-danger-subtle, main .bg-attention-subtle")).toHaveCount(0);
    await expect(page.locator('main [aria-invalid="true"]')).toHaveCount(0);
    await expect(page.locator("main .text-danger, main .text-attention")).toHaveCount(0);
}

test("first run: the main screen says to add networks, and Connect waits for them", async () => {
    await scenario("first-run");
    await tab("Routes").click();
    await tab("Connection").click();
    await expect(heading()).toHaveText("Choose your UBC networks");
    await expect(said("No UBC networks are chosen yet.")).toBeVisible();
    await expect(action()).toHaveText("Connect");
    await expect(action()).toHaveAttribute("aria-disabled", "true");
    await expect(said("Add UBC networks to connect.")).toBeVisible();
    await noFailureShown();
    await shoot("first-run");

    // Pressed anyway, Connect starts nothing and reports nothing.
    await action().click({ force: true });
    await page.waitForTimeout(500);
    await expect(heading()).toHaveText("Choose your UBC networks");
    await noFailureShown();

    // Full tunnel carries everything and needs no subnets: Connect is ready.
    await chooseTunnel("Full tunnel");
    await expect(heading()).toHaveText("Not connected");
    await expect(action()).not.toHaveAttribute("aria-disabled");
    await expect(said("Add UBC networks to connect.")).toHaveCount(0);
    // Back in split, it waits again.
    await chooseTunnel("Split tunnel");
    await expect(heading()).toHaveText("Choose your UBC networks");
    await expect(action()).toHaveAttribute("aria-disabled", "true");

    // The one button goes where the networks are added.
    await page.getByRole("button", { name: "Add UBC networks" }).click();
    await expect(heading()).toHaveText("Routes");
});

test("first run: the empty routes editor guides, and nothing is an error", async () => {
    await expect(heading()).toHaveText("Routes");
    await expect(page.getByText("No subnets yet.")).toBeVisible();
    await expect(page.getByText("Reading your settings…")).toHaveCount(0);
    const status = page.locator('main [aria-hidden="true"] p');
    await expect(status).toHaveText("Add a subnet to save.");
    const save = page.getByRole("button", { name: "Save routes" });
    await expect(save).toHaveAttribute("aria-disabled", "true");
    await noFailureShown();
    await shoot("first-run-routes");

    // Once a subnet is saved, Connect is there as usual.
    await page.getByRole("button", { name: "Add subnet" }).click();
    await page.keyboard.type("203.0.113.0/24");
    await expect(save).not.toHaveAttribute("aria-disabled");
    await save.click();
    await expect(page.getByRole("status")).toContainText("Saved.");
    await tab("Connection").click();
    await expect(action()).not.toHaveAttribute("aria-disabled");
    await expect(heading()).toHaveText("Not connected");
    await expect(said("No UBC networks are chosen yet.")).toHaveCount(0);
    await expect(said("Add UBC networks to connect.")).toHaveCount(0);
});
