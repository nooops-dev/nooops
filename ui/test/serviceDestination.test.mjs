import assert from "node:assert/strict";
import test from "node:test";
import { reviewServiceDestination } from "../src/serviceDestination.ts";

test("a new service needs the full normalized URL that the user reviewed", () => {
  const input = "https://API.example.com:443/v1/";
  const url = "https://api.example.com/v1";
  assert.equal(reviewServiceDestination(input, "").destination, url);
  for (const confirmation of ["", "https://api.example.com", url + "/other"]) {
    assert.equal(reviewServiceDestination(input, confirmation).fields, null);
  }
  assert.deepEqual(reviewServiceDestination(input, url).fields, {
    base_url: input, confirm_base_url: url,
  });
});

test("a path edit invalidates consent, including on the same host", () => {
  const original = "https://api.example.com/v1";
  const next = "https://api.example.com/v2";
  assert.equal(reviewServiceDestination(next, original).fields, null);
  assert.equal(reviewServiceDestination(next, original, original).fields, null);
  assert.deepEqual(reviewServiceDestination(next, next, original).fields, {
    base_url: next, confirm_base_url: next,
  });
});

test("unchanged Settings destinations can be saved without new consent", () => {
  const url = "https://api.example.com";
  assert.deepEqual(reviewServiceDestination(url + "/", "", url).fields, { base_url: url + "/" });
});

test("invalid destinations never produce a service payload", () => {
  for (const url of ["", "invalid", "http://api.example.com", "https://api.example.com:8443",
    "https://user@api.example.com", "https://api.example.com?q=1", "https://api.example.com/#part"]) {
    assert.equal(reviewServiceDestination(url, url).fields, null);
  }
});
