# Interfold TypeScript SDK

A powerful, type-safe TypeScript SDK for interacting with Interfold smart contracts. This SDK
provides real-time event listening, contract interaction methods, and comprehensive error handling.

## Features

- **Event-driven architecture**: Listen to smart contract events in real-time
- **Type-safe**: Built with TypeScript and uses generated types from contracts
- **Easy contract interactions**: Simple methods for reading from and writing to contracts
- **React integration**: Includes React hooks for easy frontend integration (via `@interfold/react`)
- **Modular architecture**: Tree-shakeable sub-modules for contracts, events, and encryption
- **Encryption helpers**: Standalone FHE encryption functions with optional ZK proof generation
- **Error handling**: Comprehensive error handling with custom error types
- **Gas estimation**: Built-in gas estimation for transactions
- **Event polling**: Support for both WebSocket and polling-based event listening

## Installation

```bash
pnpm add @interfold/sdk
```

## Quick Start

```typescript
import { CommitteeSize, InterfoldSDK, InterfoldEventType, RegistryEventType } from '@interfold/sdk'
import type { E3RequestParams } from '@interfold/sdk'
import { createPublicClient, createWalletClient, http, custom } from 'viem'
import { sepolia } from 'viem/chains'

// Initialize clients
const publicClient = createPublicClient({
  chain: sepolia,
  transport: http('YOUR_RPC_URL'),
})

const walletClient = createWalletClient({
  chain: sepolia,
  transport: custom(window.ethereum),
})

// Create SDK instance
const sdk = new InterfoldSDK({
  publicClient,
  walletClient,
  contracts: {
    interfold: '0x...', // Your Interfold contract address
    ciphernodeRegistry: '0x...', // Your CiphernodeRegistry contract address
    feeToken: '0x...', // Your ERC-20 fee token address
  },
  chain: sepolia,
  // Match the parameter set selected by the target E3.
  thresholdBfvParamsPresetName: 'INSECURE_THRESHOLD_64',
})

// Listen to events with the unified event system
sdk.onInterfoldEvent(InterfoldEventType.E3_REQUESTED, (event) => {
  console.log('E3 Requested:', event.data)
})

sdk.onInterfoldEvent(RegistryEventType.COMMITTEE_RANDOMNESS_REQUESTED, (event) => {
  console.log('Committee randomness requested:', event.data)
})

// Interact with contracts
const now = BigInt(Math.floor(Date.now() / 1000))
// Without the annotation, `profile` and the hex fields widen to `string`.
const requestParams: E3RequestParams = {
  committeeSize: CommitteeSize.Minimum,
  inputWindow: [now, now + 300n] as const,
  e3Program: '0x...',
  profile: 'ss-insecure-64', // Development only
  computeProviderParams: '0x...',
  customParams: '0x...',
}
const quote = await sdk.getE3Quote(requestParams)
const approvalHash = await sdk.approveFeeToken(quote)
await sdk.waitForTransaction(approvalHash)
const hash = await sdk.requestE3({ ...requestParams, maxFee: quote })
```

### Factory Method

For a simpler setup (especially on the server), use the static `InterfoldSDK.create()` factory:

```typescript
import { InterfoldSDK } from '@interfold/sdk'
import { sepolia } from 'viem/chains'

const sdk = InterfoldSDK.create({
  rpcUrl: 'wss://sepolia.example.com',
  contracts: {
    interfold: '0x...',
    ciphernodeRegistry: '0x...',
    feeToken: '0x...',
  },
  chain: sepolia,
  privateKey: '0x...', // optional — omit for read-only
  // Match the parameter set selected by the target E3.
  thresholdBfvParamsPresetName: 'INSECURE_THRESHOLD_64',
})
```

The factory auto-detects HTTP vs WebSocket transports and creates the appropriate viem clients.

## Usage within a browser

Usage within a typescript project should work out of the box, however in order to use wasm related
functionality of the SDK within the browser vite you must do the following:

- Use `vite`
- Use the `vite-plugin-top-level-await` plugin
- Use the `vite-plugin-wasm` plugin
- Exclude the `@interfold/wasm` package from bundling optimization.

This will enable `vite` to correctly bundle and serve the wasm bundle we use effectively.

```
import { defineConfig } from 'vite'
import wasm from 'vite-plugin-wasm'
import topLevelAwait from 'vite-plugin-top-level-await'

export default defineConfig({
  // other config ...
  optimizeDeps: {
    exclude: ['@interfold/wasm'],
  },
  plugins: [wasm(), topLevelAwait()],
})
```

## Event System

The SDK uses a unified event system with TypeScript enums for type safety:

### Interfold Events

```typescript
enum InterfoldEventType {
  // E3 Lifecycle
  E3_REQUESTED = 'E3Requested',
  CIPHERTEXT_OUTPUT_PUBLISHED = 'CiphertextOutputPublished',
  PLAINTEXT_OUTPUT_PUBLISHED = 'PlaintextOutputPublished',

  // E3 Program Management
  E3_PROGRAM_REGISTERED = 'E3ProgramRegistered',

  // Encryption Scheme Management
  ENCRYPTION_SCHEME_ENABLED = 'EncryptionSchemeEnabled',

  // Configuration
  CIPHERNODE_REGISTRY_SET = 'CiphernodeRegistrySet',
  MAX_DURATION_SET = 'MaxDurationSet',
  PARAM_SET_REGISTERED = 'ParamSetRegistered',
  OWNERSHIP_TRANSFERRED = 'OwnershipTransferred',
  INITIALIZED = 'Initialized',
}
```

### Registry Events

```typescript
enum RegistryEventType {
  // On-chain legacy event retained only for pre-VRF registry logs. The
  // ciphernode runtime creates its separate durable CommitteeRequested event
  // after the Registry accepts a VRF response.
  COMMITTEE_REQUESTED = 'CommitteeRequested',
  COMMITTEE_RANDOMNESS_REQUESTED = 'CommitteeRandomnessRequested',
  RANDOMNESS_CIRCUIT_BREAKER_TRIPPED = 'RandomnessCircuitBreakerTripped',
  COMMITTEE_PUBLISHED = 'CommitteePublished',
  COMMITTEE_FINALIZED = 'SortitionCommitteeFinalized',
  INTERFOLD_SET = 'InterfoldSet',
  OWNERSHIP_TRANSFERRED = 'OwnershipTransferred',
  INITIALIZED = 'Initialized',
}
```

### Randomness Provider Events

The provider address is frozen for each E3 and can change after governance rotation, so it is not
part of the static SDK contract addresses. Read `provider`, `requestId`, and `e3Id` from
`CommitteeRandomnessRequested`, then watch that provider through the main SDK:

```typescript
await sdk.onRandomnessProviderEvent(
  provider,
  RandomnessProviderEventType.RANDOMNESS_FULFILLED,
  ({ data }) => {
    console.log(data.requestId, data.e3Id, data.fulfilledAt)
  },
)
```

Use `sdk.getHistoricalRandomnessProviderEvents` with explicit block bounds to recover earlier
fulfillments. Start the live watcher at `historicalToBlock + 1n` so the historical and live ranges
do not overlap. Historical reads are split into bounded RPC queries, and live watchers suppress
duplicate delivery of the same log. `RandomnessFulfilled` proves that the provider stored a
response. The Registry remains authoritative about whether that response was timely and usable. If
the listener config does not define `fromBlock`, the history method requires it as an argument.
Subscribers that share one provider and event watcher must use the same explicit `fromBlock`, or
omit it to join the active watcher.

### Event Data Structure

Each event follows a consistent structure:

```typescript
interface InterfoldEvent<T extends AllEventTypes> {
  type: T
  data: EventData[T] // Typed based on event type
  log: Log // Raw viem log
  timestamp: Date
  blockNumber: bigint
  transactionHash: string
}
```

## React Integration

The SDK includes a React hook via the `@interfold/react` package:

```bash
pnpm add @interfold/react
```

```typescript
import { useInterfoldSDK } from '@interfold/react'

function MyComponent() {
  const {
    sdk,
    isInitialized,
    error,
    requestE3,
    onInterfoldEvent,
    off,
    InterfoldEventType,
    RegistryEventType,
  } = useInterfoldSDK({
    contracts: {
      interfold: '0x...',
      ciphernodeRegistry: '0x...',
      feeToken: '0x...',
    },
    autoConnect: true,
    // 'INSECURE_THRESHOLD_64' for local dev and Sepolia; 'SECURE_THRESHOLD_8192' for production
    thresholdBfvParamsPresetName: 'INSECURE_THRESHOLD_64',
  })

  useEffect(() => {
    if (isInitialized) {
      const handler = (event) => {
        console.log('New E3 request:', event)
      }
      onInterfoldEvent(InterfoldEventType.E3_REQUESTED, handler)
      return () => off(InterfoldEventType.E3_REQUESTED, handler)
    }
  }, [isInitialized])

  return (
    <div>
      {error && <p>Error: {error}</p>}
      {!isInitialized && <p>Initializing...</p>}
      {/* Your UI */}
    </div>
  )
}
```

The hook uses wagmi's `usePublicClient` and `useWalletClient` under the hood, so your app must be
wrapped in a wagmi provider.

## Encryption Functions

The SDK provides standalone encryption functions for FHE (Fully Homomorphic Encryption) operations.
These can be used via the SDK instance or imported directly for tree-shaking:

### Via the SDK instance

```typescript
// Generate a public key
const publicKey = await sdk.generatePublicKey()

// Encrypt a single number
const encrypted = await sdk.encryptNumber(42n, publicKey)

// Encrypt a vector
const encryptedVec = await sdk.encryptVector(BigUint64Array.from([1n, 2n, 3n]), publicKey)

// Encrypt with ZK proof generation
const { encryptedData, proof } = await sdk.encryptNumberAndGenProof(42n, publicKey)
```

### Standalone imports

```typescript
import {
  generatePublicKey,
  encryptNumber,
  encryptVector,
  encryptNumberAndGenProof,
  encryptVectorAndGenProof,
  encryptNumberAndGenInputs,
  encryptVectorAndGenInputs,
  computePublicKeyCommitment,
  getThresholdBfvParamsSet,
} from '@interfold/sdk'

// 'INSECURE_THRESHOLD_64' for local dev and Sepolia; 'SECURE_THRESHOLD_8192' for production
const presetName = 'INSECURE_THRESHOLD_64'

const publicKey = await generatePublicKey(presetName)
const encrypted = await encryptNumber(42n, publicKey, presetName)
const { encryptedData, proof } = await encryptNumberAndGenProof(42n, publicKey, presetName)
```

## Modular Imports

The SDK is organized into three sub-modules that can be imported independently for tree-shaking:

```typescript
// Encryption functions and types
import { generatePublicKey, encryptNumber } from '@interfold/sdk/crypto'

// Contract client and types
import { ContractClient } from '@interfold/sdk/contracts'
import type { ContractAddresses, E3 } from '@interfold/sdk/contracts'

// Event listener and types
import { EventListener, InterfoldEventType, RegistryEventType } from '@interfold/sdk/events'
```

All sub-module exports are also re-exported from the main `@interfold/sdk` entry point for
convenience.

## API Reference

### Core Methods

#### Contract Interactions

```typescript
// Approve fee token spending
await sdk.approveFeeToken(amount: bigint);

// Request a new E3 computation
await sdk.requestE3({
  committeeSize: CommitteeSize.Minimum,
  inputWindow: [bigint, bigint],
  e3Program: `0x${string}`,
  profile: 'ss-insecure-64',
  computeProviderParams: `0x${string}`,
  customParams: '0x',
  maxFee: amount,
  gasLimit: 1_500_000n
});

// Publish ciphertext output
await sdk.publishCiphertextOutput(e3Id, {
  contentHash,
  ciphertextCommitment,
  computeProof,
  availabilityProof,
}, gasLimit);

// Read operations
const e3Data = await sdk.getE3(e3Id: bigint);
const publicKey = await sdk.getE3PublicKey(e3Id: bigint);
const quote = await sdk.getE3Quote(params: E3RequestParams);
const stage = await sdk.getE3Stage(e3Id: bigint);
const reason = await sdk.getFailureReason(e3Id: bigint);
```

The original requester can cancel only while the E3 is `Requested`, after the randomness deadline,
and only if no timely VRF result is usable. A valid result disables cancellation. The failure path
returns all service fee escrow and keeps the flat randomness fee charged.

```ts
const hash = await sdk.cancelE3(e3Id)
await sdk.waitForTransaction(hash)
```

#### Event Handling

```typescript
sdk.onInterfoldEvent(eventType: AllEventTypes, callback: EventCallback);

sdk.off(eventType: AllEventTypes, callback: EventCallback);

sdk.once(eventType: AllEventTypes, callback: EventCallback);

const logs = await sdk.getHistoricalEvents(
  eventType: AllEventTypes,
  fromBlock?: bigint,
  toBlock?: bigint
);

// Event polling (if websockets unavailable)
await sdk.startEventPolling();
sdk.stopEventPolling();
```

Committee public keys are emitted as `CommitteePublicKeyChunkPublished` events. Reassemble the
canonical chunk sequence, check its Keccak hash, and validate the decoded key against the event's
proven `pkCommitment` before using it for encryption.

> **Security:** you MUST validate the assembled key. `CommitteePublicKeyAssembler.add` returns the
> first candidate that completes. Its chunks match the candidate hash, but that hash comes from the
> publisher, and any single committee member can publish a key of its own. Only
> `sdk.validatePublicKeyCommitment(publicKey, pkCommitment)` proves that the key is the one the
> committee generated. The assembler does not run this check. Never encrypt to a key that fails it.
> When a key fails the check, keep passing events to `add`: another publisher can still complete the
> correct key.

```typescript
import { hexToBytes } from 'viem'
import { CommitteePublicKeyAssembler, RegistryEventType } from '@interfold/sdk'

const assembler = new CommitteePublicKeyAssembler()

await sdk.onInterfoldEvent(
  RegistryEventType.COMMITTEE_PUBLIC_KEY_CHUNK_PUBLISHED,
  async (event) => {
    const assembled = assembler.add(event.data)
    if (!assembled) return

    if (
      !(await sdk.validatePublicKeyCommitment(
        assembled.publicKey,
        hexToBytes(assembled.pkCommitment),
      ))
    ) {
      throw new Error('Committee public-key commitment mismatch')
    }

    assembler.clear(assembled.e3Id)
    // assembled.publicKey is now safe to pass to the encryption methods.
  },
)
```

The assembler bounds its memory with two limits. Each is a constructor parameter, in this order:

| Limit          | Default                                             | Meaning                                                                                                                                                                                                          |
| -------------- | --------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Tracked E3s    | `DEFAULT_MAX_TRACKED_COMMITTEE_KEYS` (128)          | The least recently used E3 is evicted first.                                                                                                                                                                     |
| Buffered bytes | `DEFAULT_MAX_BUFFERED_COMMITTEE_KEY_BYTES` (64 MiB) | Bytes of the distinct chunks held in incomplete keys. At least `MAX_COMMITTEE_PUBLIC_KEY_BYTES` (16 MiB). A chunk that many publishers sent with the same bytes counts once. When the buffer is full, see below. |

The assembler keeps one candidate per publisher. It tracks at most as many candidates for an E3 as
the E3 has committee members: the `nodes` list that every chunk event carries. The limit is not
configurable. It fits a 19-member l-BFV committee and a 45-member trBFV committee.

Each publisher has its own assembly. Publishers of one E3 that send the same bytes for a chunk of
the same candidate share one stored copy. Honest publishers all stream the same key, so they cost
one copy, not one copy each. A publisher that claims a candidate hash but sends other bytes gets its
own copy and fails its own hash check. It does not change the assemblies of the other publishers.

When the buffer is full, the assembler evicts the least recently used other E3s first. Then it
evicts assemblies of the same E3 that rank lower than the assembly that needs room. An assembly
ranks by its support, the number of publishers that chose the same candidate hash. An assembly with
less support ranks lower. With equal support, an assembly with fewer bytes ranks lower, then an
assembly that started later. An assembly never evicts one that ranks higher, so a publisher that
streams fast cannot push out a key that more publishers back. If no room is possible, the assembler
drops the incoming chunk without marking its candidate invalid. An evicted honest assembly can
recover, because each later honest publisher streams the whole key. At least one candidate can
always finish, because the buffer holds at least one complete key.

`bufferedByteLength` reports the bytes currently held. `clear(e3Id)` releases an E3 and makes the
assembler ignore its later chunks, so other publishers' chunks of the same key are not buffered
again. Evicted incomplete keys can be rebuilt by replaying their chunk events.

#### Encryption

```typescript
// Get BFV parameter set
const params = await sdk.getThresholdBfvParamsSet();

// Key generation
const publicKey = await sdk.generatePublicKey();
const commitment = await sdk.computePublicKeyCommitment(publicKey);
const isValid = await sdk.validatePublicKeyCommitment(publicKey, commitment);

// Encrypt data
const encrypted = await sdk.encryptNumber(data: bigint, publicKey: Uint8Array);
const encryptedVec = await sdk.encryptVector(data: BigUint64Array, publicKey: Uint8Array);

// Encrypt with proof inputs (for ZK verification)
const { encryptedData, circuitInputs } = await sdk.encryptNumberAndGenInputs(data, publicKey);
const { encryptedData, circuitInputs } = await sdk.encryptVectorAndGenInputs(data, publicKey);

// Encrypt with full ZK proof generation
const { encryptedData, proof } = await sdk.encryptNumberAndGenProof(data, publicKey);
const { encryptedData, proof } = await sdk.encryptVectorAndGenProof(data, publicKey);
```

#### Utilities

```typescript
// Gas estimation
const gas = await sdk.estimateGas(functionName, args, contractAddress, abi, value?);

// Transaction waiting
const receipt = await sdk.waitForTransaction(hash);

// Cleanup
sdk.cleanup();
```

## Configuration

```typescript
interface SDKConfig {
  publicClient: PublicClient
  walletClient?: WalletClient
  contracts: {
    interfold: `0x${string}`
    ciphernodeRegistry: `0x${string}`
    feeToken: `0x${string}`
  }
  chain?: Chain
  thresholdBfvParamsPresetName: ThresholdBfvParamsPresetName
}
```

`thresholdBfvParamsPresetName` selects the BFV parameter set used for encryption. It must match the
on-chain `paramSet` index registered in the Interfold contract:

| Preset name                 | On-chain `paramSet` index | Use case                                                                       |
| --------------------------- | ------------------------- | ------------------------------------------------------------------------------ |
| `'INSECURE_THRESHOLD_64'`   | `4`                       | Fast local or testnet trBFV work. This preset is not cryptographically secure. |
| `'SECURE_THRESHOLD_8192'`   | `3`                       | Production-equivalent work with degree 8192 and three ciphertext moduli.       |
| `'SECURE_THRESHOLD_16384'`  | `5`                       | l-BFV work with degree 16384 and six ciphertext moduli.                        |
| `'INSECURE_THRESHOLD_LBFV'` | `6`                       | Fast local or testnet l-BFV work at degree 128. Not cryptographically secure.  |

| Network           | Supported presets                                                                                                 |
| ----------------- | ----------------------------------------------------------------------------------------------------------------- |
| Local development | `'INSECURE_THRESHOLD_64'`, `'INSECURE_THRESHOLD_LBFV'`, `'SECURE_THRESHOLD_8192'`, and `'SECURE_THRESHOLD_16384'` |
| Sepolia testnet   | `'INSECURE_THRESHOLD_64'`, `'INSECURE_THRESHOLD_LBFV'`, `'SECURE_THRESHOLD_8192'`, and `'SECURE_THRESHOLD_16384'` |
| Ethereum mainnet  | `'SECURE_THRESHOLD_8192'` only                                                                                    |

New requests select `profile` together with `committeeSize`. The SDK can quote and submit
`ss-insecure-64`, `ss-secure-8192`, `ss-insecure-lbfv` and `ss-secure-16384`. The two l-BFV profiles
support the `Minimum`, `Micro`, and `Small` committees. The SDK derives the registry slot and
protocol/DKG/committee-bound configuration ID; do not supply a separate parameter-set or protocol
selector. For new work, `sync-insecure-64` and `sync-secure-8192` select their respective x3
definition at Minimum, Micro, Small and Medium. Degree 64 is for private rehearsal. All synchronized
requests fail before the SDK contacts RPC.

Use the preset that the target E3 selects. This package includes proof artifacts for
`'INSECURE_THRESHOLD_64'` (trBFV) and for the l-BFV presets `'INSECURE_THRESHOLD_LBFV'` and
`'SECURE_THRESHOLD_16384'`. For secure-8192 proof generation, use matching application artifacts
such as the `@crisp-e3/sdk/secure-8192` entry point, or compile your own artifacts.

### Proving: embedded circuits or your own

`generateProof()`, `encryptNumberAndGenProof()`, and `encryptVectorAndGenProof()` run the
user-data-encryption (UDE) circuits bundled in this package (`scripts/compile-circuits.sh`). The
trBFV circuit is compiled with `--preset insecure-64 --committee minimum`, so it only matches
`'INSECURE_THRESHOLD_64'` and a minimum-size committee. With `'SECURE_THRESHOLD_8192'`,
`encryptNumberAndGenInputs()` returns N=8192 circuit inputs that the bundled N=64 circuit cannot
execute. The l-BFV presets use the chunked proof bundle of their own preset.

An l-BFV proof has five public inputs, in this order: `ct0_vk_chain`, `ct1_vk_chain`,
`pk_commitment`, `ct_commitment`, `k1_commitment`. The two chains bind the verification key of every
circuit in the proof tree. A verifier MUST compare both, as field elements, to the values that
`getUserDataEncryptionVkChains(preset)` returns for the bundle it trusts. Without the comparison, a
proof from any circuit with a matching public-input shape at any level of the tree is accepted.

The verifier MUST also bind the proof to the committee key of the E3 it belongs to. Public input 2
commits to row 0 of the committee key envelope (`aggregate_pk[0]`), the key that the proof encrypts
under. It is not the value that `getE3PublicKey(e3Id)` returns: that registry commitment covers the
whole envelope, all rows and the relinearization key. Use
`sdk.verifyUserDataEncryptionBinding(proof.publicInputs, committeeKey, pkCommitment)`, where
`committeeKey` is the E3's assembled key envelope and `pkCommitment` is
`hexToBytes(await sdk.getE3PublicKey(e3Id))`. It returns `true` only when all of these hold:

1. The envelope hashes to `pkCommitment`. The DKG proof authenticated this commitment, so this
   covers every row of the key, including row 0.
2. Public inputs 0 and 1 equal the VK chains of the bundle.
3. Public input 2 equals `sdk.computeEncryptionKeyCommitment(committeeKey)`, the commitment of row 0
   of that envelope.

A proof for the key of one E3 fails this check for the key of another E3. The check does not verify
the proof. Verify the proof with its verification key, and compare public input 3 to
`computeCiphertextCommitment` of the ciphertext.

For on-chain Honk verification, compile your own UDE, app, and fold circuits for the preset and
committee your deployment uses, emit the Solidity verifier from them, and feed them the witness from
`encryptNumberAndGenInputs()`. The [CRISP repository](https://github.com/theinterfold/CRISP) shows
the full flow. Secure artifacts may ship here in a later release.

## Error Handling

The SDK includes comprehensive error handling:

```typescript
import { SDKError } from '@interfold/sdk'

try {
  await sdk.requestE3(params)
} catch (error) {
  if (error instanceof SDKError) {
    console.error(`SDK Error (${error.code}): ${error.message}`)
  } else {
    console.error('Unexpected error:', error)
  }
}
```

## Development

### Building the SDK

```bash
cd packages/interfold-sdk
pnpm build
```

### Running the Demo

```bash
cd examples/basic/client
pnpm install
pnpm dev
```

The demo showcases all SDK features including real-time event listening and contract interactions.

### Testing

```bash
cd packages/interfold-sdk
pnpm test
```

## Architecture

The SDK is organized into a modular architecture with three domain-specific sub-modules:

- **InterfoldSDK** (`interfold-sdk.ts`): Main orchestrator class that delegates to sub-modules
- **Contracts** (`contracts/`): `ContractClient` for contract read/write operations, type
  definitions for contract addresses and E3 data
- **Events** (`events/`): `EventListener` for real-time and historical event subscriptions, typed
  event enums and data interfaces
- **Encryption** (`encryption/`): Standalone FHE encryption functions, BFV parameter management, ZK
  proof generation
- **Utils** (`utils.ts`): Helper functions, error classes, encoding utilities

Each sub-module has its own `index.ts` entry point and can be imported independently.

## License

This project is licensed under the MIT License.
