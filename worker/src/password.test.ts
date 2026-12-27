import { describe, expect, it } from "vitest";
import { evaluatePassword } from "@nooops/shared";

describe("shared: evaluatePassword", () => {
  it("rejects short, weak, common, or username-containing passwords", () => {
    expect(evaluatePassword("short1!A").valid).toBe(false);
    expect(evaluatePassword("alllowercase123!").valid).toBe(false);
    expect(evaluatePassword("NoNumbersHere!!").valid).toBe(false);
    expect(evaluatePassword("NoSymbolsHere12").valid).toBe(false);
    expect(evaluatePassword("Password1234!").valid).toBe(false);
    expect(evaluatePassword("MyAlexVault123!", "alex").valid).toBe(false);
  });

  it("accepts strong 12+ and 16+ character passphrases with all classes", () => {
    const strong = evaluatePassword("Timber!Falcon9#Pine", "alex");
    expect(strong.valid).toBe(true);
    expect(strong.score).toBe(4);
    expect(strong.label).toBe("Very strong");

    const good = evaluatePassword("K9!vQ2#mZ7pL", "alex");
    expect(good.valid).toBe(true);
    expect(good.score).toBe(3);
    expect(good.label).toBe("Strong");
  });
});
