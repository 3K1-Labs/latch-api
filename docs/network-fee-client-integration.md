# Network fee: client integration

Users pay the network fee for sends and swaps, in XLM or USDC. The backend
chooses the token and works out the fee. The client only displays it and
handles the fee errors.

## Where the fee comes from

Every build response includes the fee. No extra call is needed.

| Client | Endpoint | Field |
|---|---|---|
| Mobile | `POST /v1/transaction/build-send`, `POST /v1/transaction/build-swap` | `data.network_fee` |
| Web app / extension | `POST /api/transaction/build-send`, `POST /api/transaction/build-swap` | `networkFee` |

Mobile (snake_case):

```json
"network_fee": {
  "token": "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA",
  "symbol": "USDC",
  "max_amount": "0.7200000",
  "max_amount_raw": "7200000"
}
```

Web (camelCase): `token`, `symbol`, `maxAmount`, `maxAmountRaw`.

| Field | Meaning |
|---|---|
| `symbol` | `"XLM"` or `"USDC"`: the token the fee is paid in |
| `token` | That token's contract address |
| `max_amount` | Display value, 7 decimals |
| `max_amount_raw` | The same value in raw 7-decimal units. Use it for any math. |

**`max_amount` is a maximum, not the charge.** The user is charged the real
cost, which is usually about half of it. The user can never be charged more
than this.

## Fee token

The backend picks the token. The client never sends one.

1. **XLM** if the wallet holds enough XLM for the fee plus any XLM the
   transaction itself spends.
2. Otherwise **USDC**, on the same check.
3. Otherwise the build fails with `INSUFFICIENT_FEE_BALANCE`.

Sending a wallet's entire XLM balance therefore makes the fee come out of
USDC. If the wallet has no USDC either, the build fails.

## Mobile

`src/api/transaction-build.ts` already maps the field to
`BuiltTransaction.networkFee`:

```ts
export interface NetworkFee {
  token: string;
  symbol: string;      // "XLM" | "USDC"
  maxAmount: string;   // display
  maxAmountRaw: string;
}
```

### What to change

1. **Show the fee on the review screen, before the user signs:**

   ```tsx
   <Text>Network fee: up to {built.networkFee.maxAmount} {built.networkFee.symbol}</Text>
   ```

   Always say "up to", because this is the maximum. Trim trailing zeros for
   display if you like (`0.7200000` → `0.72`).

2. **Fix the success screen.** `SuccessStep.tsx` currently shows `maxAmount`
   as "Network fee", which reads as the amount charged. Remove it, or change
   the label to "Max network fee".

3. **When the fee is in the same token being sent,** show the total so users
   aren't surprised. Sending 10 USDC with a USDC fee costs up to
   `10 + maxAmount` USDC. Compare `networkFee.token` with the asset being
   sent, and add the amounts using `maxAmountRaw` with BigInt:

   ```ts
   const total = BigInt(amountRaw) + BigInt(built.networkFee.maxAmountRaw);
   ```

4. **"Max" button:** if the fee could come out of the token being sent,
   sending the full balance fails. Leave room for the fee, or warn the user.

## Errors to handle

The build and submit endpoints return these codes. The error shape is
`{ "error": { "code", "message" } }`.

| Code | HTTP | When | What the client should do |
|---|---|---|---|
| `INSUFFICIENT_FEE_BALANCE` | 400 | Build or submit | "Not enough XLM or USDC to pay the network fee." Prompt the user to add XLM or USDC. |
| `FEE_QUOTE_STALE` | 409 | Submit | The fee changed after signing. **Build again, show the new fee, and ask the user to sign again.** Don't resubmit the old transaction. |
| `FEE_RULE_NOT_FOUND` | 400 | Build | This signer can't authorize the fee payment. The wallet's rules need reconfiguring. |
| `TOO_MANY_FAILED_TRANSACTIONS` | 429 | Submit | Too many recent failures from this wallet. Ask the user to try later. |
| `RATE_LIMITED` | 429 | Any | Back off and retry. |
| `BAD_GATEWAY` | 503 | Any | The fee service is temporarily unavailable. Retry. |

## Flow

```
build-send / build-swap ──► show "Network fee: up to X SYMBOL"
        │
   user signs
        │
     submit ──► success
        │
        └─ FEE_QUOTE_STALE ──► build again ──► show the new fee ──► sign ──► submit
```

## Not available yet

- **Fee estimate:** a likely-cost figure next to the maximum
  (`estimated_amount`). Planned for the build response.
- **Amount actually charged:** the fee charged, returned after submit. Planned
  for the submit response.

Until these ship, show only the maximum, labelled "up to".
