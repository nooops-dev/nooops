import type { RootMetadata, SignedEnvelope } from "./tuf.js";

/**
 * The release trust root shipped inside the CLI (public keys only). It is the starting point
 * for verifying updates when no trusted-root.json has been saved yet; a saved, newer root wins.
 * Must stay identical to ui/public/root.json (checked by auto-update.test.ts).
 */
export const EMBEDDED_ROOT = {
  "signed": {
    "type": "root",
    "version": 1,
    "expires": "2027-12-15T19:21:20.962Z",
    "keys": {
      "ee6c2c62a143c51f": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEARnvMgsZUZ4OS2qqOEMcez5i9Z/fP1YXsUeNpAKZS2xw=\n-----END PUBLIC KEY-----\n",
      "cbcdb9a89e2e40e7": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAFOdkoaN+yjgiMudfHEsHTeM3EBL/L82wcgf5bqR700k=\n-----END PUBLIC KEY-----\n",
      "876e2f6cee8fcd92": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAIhEwJRexu+xJ61FyQ5G8A7SKrqT4RFFRv5H/jj3fTRM=\n-----END PUBLIC KEY-----\n",
      "d00326381980b990": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAXwPTZSC0SKNFvyfAY+PBJqeMEQMVzV/StqEXPJpVa3A=\n-----END PUBLIC KEY-----\n",
      "18f2d2b3acccbbcb": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAgqCY1NmwKeKegHgo+riVp6CmdJDoEQrJCozjeGdSx7w=\n-----END PUBLIC KEY-----\n",
      "c492fc34b24ce3eb": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAHW8rBTcRtcqWQzob3pLLMGT3RECBduidbzSrsRNABDg=\n-----END PUBLIC KEY-----\n",
      "929cfc99e8504559": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAKOUsFYicaL8Z9AJl8g/YQaGfUxdH9YRquUvBN3qdo9U=\n-----END PUBLIC KEY-----\n"
    },
    "roles": {
      "root": {
        "keyids": [
          "ee6c2c62a143c51f",
          "cbcdb9a89e2e40e7",
          "876e2f6cee8fcd92"
        ],
        "threshold": 2
      },
      "targets": {
        "keyids": [
          "d00326381980b990",
          "18f2d2b3acccbbcb",
          "c492fc34b24ce3eb"
        ],
        "threshold": 2
      },
      "timestamp": {
        "keyids": [
          "929cfc99e8504559"
        ],
        "threshold": 1
      }
    }
  },
  "signatures": [
    {
      "keyid": "ee6c2c62a143c51f",
      "sig": "Gc6BKGBM2X2w1oNDZNId1vMBflv/NjPVKiyc12Cd1uD7NS63NEyMhj8J+MASTVCHrqFtQeW1FVnG+AWr9+R3Aw=="
    },
    {
      "keyid": "cbcdb9a89e2e40e7",
      "sig": "jHs96FwKzGKO0PZghgwDthwvb1KzKX2q8jm+x+Ll8WQB5B0IWPsD+JI5BAY8XiHgss4+Z/n9PxtV+Tqw3HEUDQ=="
    },
    {
      "keyid": "876e2f6cee8fcd92",
      "sig": "pgPMhiTKV8Bkj0DyaGZRd86ce1/Eblm8NxHpjhqWWnBApqMm6rVLNl9W76UUQVfJKe2g83ybEt6PGcRPD5XfCw=="
    }
  ]
} as unknown as SignedEnvelope<RootMetadata>;
