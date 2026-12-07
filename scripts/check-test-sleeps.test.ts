import { describe, expect, test } from "vite-plus/test";

import { checkTestSleeps } from "./check-test-sleeps.ts";

describe("checkTestSleeps", () => {
  test("reports bare tokio/thread sleeps", () => {
    const text = [
      "#[tokio::test]",
      "async fn waits() {",
      "    tokio::time::sleep(Duration::from_millis(5)).await;",
      "    std::thread::sleep(Duration::from_millis(5));",
      "}",
    ].join("\n");
    const errors = checkTestSleeps("x.rs", text);
    expect(errors).toHaveLength(2);
    expect(errors[0]).toContain("x.rs:3");
    expect(errors[1]).toContain("x.rs:4");
  });

  test("start_paused attribute on the enclosing fn exempts", () => {
    const text = [
      "#[tokio::test(start_paused = true)]",
      "async fn virtual_time() {",
      "    tokio::time::sleep(Duration::from_secs(5)).await;",
      "}",
    ].join("\n");
    expect(checkTestSleeps("x.rs", text)).toHaveLength(0);
  });

  test("non-paused tokio::test does not exempt", () => {
    const text = [
      "#[tokio::test]",
      "async fn real() {",
      "    tokio::time::sleep(Duration::from_secs(5)).await;",
      "}",
    ].join("\n");
    expect(checkTestSleeps("x.rs", text)).toHaveLength(1);
  });

  test("allow comment on the same or the previous line exempts", () => {
    const text = [
      "async fn helper() {",
      "    tokio::time::sleep(Duration::from_millis(5)).await; // real-time: poll interval",
      "    // real-time: bunker answer spacing",
      "    tokio::time::sleep(Duration::from_millis(5)).await;",
      "    // real-time:",
      "    tokio::time::sleep(Duration::from_millis(5)).await;",
      "}",
    ].join("\n");
    expect(checkTestSleeps("x.rs", text)).toHaveLength(1);
  });

  test("the exemption does not leak across fns", () => {
    const text = [
      "#[tokio::test(start_paused = true)]",
      "async fn paused() {",
      "    tokio::time::sleep(Duration::from_millis(5)).await;",
      "}",
      "#[tokio::test]",
      "async fn real() {",
      "    tokio::time::sleep(Duration::from_millis(5)).await;",
      "}",
    ].join("\n");
    expect(checkTestSleeps("x.rs", text)).toHaveLength(1);
  });
});
