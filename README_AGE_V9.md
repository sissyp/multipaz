# Native age predicates in Longfellow and Multipaz (V9)

## 1. Purpose

The purpose of this implementation is to allow a holder to prove that they are at least N years old, where N is specified by the verifier, without disclosing their date of birth. We use the `birth_date` attribute of an existing mDL. Thus, the issuer does not need to issue an `age_over_N` attribute for each possible value of N, and no changes are required in the issuance process.

For example, a verifier may request `age_over_40` even if the credential only contains the conventional `age_over_18` and `age_over_21` attributes. In this implementation, `age_over_N` means age >= N, with N an integer in [1, 120]. The date of birth is a private input to the prover. The age threshold and reference date are public inputs. The reference date is derived from the verifier's UTC clock. For a person born on February 29, February 28 is treated as their birthday in non-leap years.

## 2. Implementation

The implementation consists of two parts:

- Longfellow: we extend the Rust implementation with a V9 circuit that evaluates the age predicate over an issuer-authenticated date of birth. The circuit checks the calendar date and age condition, rather than relying on a cutoff date calculated by the holder. It also checks the association of the DOB digest with the mDL namespace in the signed MSO. The prover and verifier use the same pinned circuit. The verifier does not receive the DOB as an input.
- Multipaz: we introduce a separate age predicate implementation under `multipaz-longfellow`. We use a separate Rust library (`libzkp_age.so`) and Kotlin classes to integrate it into the existing mdoc presentment and verification mechanisms. The existing Longfellow library (`libzkp.so`) and its ordinary ZK system are kept available. The experimental V8 age extension is not used by this integration.

### 2.1 Longfellow

The modified Longfellow source is in the separate `longfellow-dob-only` repository. The relevant Rust code is under `rust/applications/mdoc_zk`, in particular the circuit, compilation and runtime components. The V9 circuit supports the ES256 COSE protected-header profiles tested with and without X5T. It uses a fixed supported MSO encoding profile; not every valid mDL encoding is necessarily supported.

The native bridge is in `multipaz-longfellow/rust-age` in the Multipaz repository. It includes the pinned circuit archive (`circuits/circuits.zst`) and exposes the following functions:

- `run_mdoc_prover_age`: generates a proof from the private mdoc input and the public parameters.
- `run_mdoc_verifier_age`: verifies the proof using the public parameters and trusted issuer public key, without receiving the DOB.
- `free_age_proof`: releases memory allocated for the proof by the native library.

### 2.2 Multipaz

The age-specific Kotlin classes are in the package `org.multipaz.mdoc.zkp.longfellow.agepredicate` under `multipaz-longfellow/src`. The common classes define the request and policy; the native integration is in `javaSharedMain` (Android and JVM).

| Class | Purpose |
| --- | --- |
| `AgePredicateRequest` | Defines the requested threshold and reference date. |
| `AgePredicateChallenge` | Includes the request and verifier timestamp. |
| `AgePredicatePolicy` | Defines the supported predicates and date validation rules. |
| `AgePredicateSpec` | Encodes and validates the V9 ZK system specification. |
| `AgePredicateManager` | Creates holder/verifier sessions, checks their freshness, binds them to the session transcript and calls the native prover/verifier. |
| `AgePredicateZkSystem` | Implements the age-specific ZK system and connects the manager to the Multipaz presentment and verification mechanisms. |
| `AgePredicateCLibrary` | Defines the JNA bindings to the Rust library. |
| `AgePredicateNatives` | Wraps native calls and handles proof buffers. |
| `AgePredicateNativePlatform` | Checks architecture and required platform features before loading the library. |
| `AgePredicateIssuerKeys` | Extracts issuer key coordinates and prepares the verifier-side trusted key resolver. |
| `AgePredicateWallet` | Exposes the holder system for registration in the wallet. |
| `AgePredicateVerifierSession` | Exposes a request-specific verification interface. |

`AgePredicateManager` is internal. The wallet registers the system through `AgePredicateWallet.createHolderSystemOrNull()`, and the verifier creates a session through `AgePredicateVerifierSession.start(...)`. The verifier server uses `NativeAgeV9Sessions` to manage its pending sessions. The sessions are single-use and have a 120-second lifetime.

Some changes were also required in the core Multipaz module. Normally, a requested mdoc claim is matched against the claims stored in the credential. In our case, the requested `age_over_N` claim may not exist in the credential. `ZkProofInputProvider` allows a ZK system to specify the actual private inputs required for the proof. `ZkVerifiedPredicateProvider` allows the verifier to represent successfully verified predicates separately from disclosed attributes. Changes in request matching, presentment and verification make use of these interfaces. A pending age predicate is not treated as an already verified attribute.

### 2.3 Presentment and verification

1. The verifier requests `age_over_N` and specifies a mandatory V9 ZK proof. It binds the request to its session transcript, timestamp and reference date.
2. The wallet matches an existing mDL that contains `birth_date` and has a suitable device signing key. It uses the issuer-signed DOB as a private input to the prover.
3. The native prover generates the proof. The private mdoc used for proof generation is not the document sent to the verifier. The V9 response is intended to contain the proof and required issuer certificate information, without disclosed issuer or device claim values.
4. The verifier checks the original request, validates issuer trust, and verifies the proof against the original session and public parameters. Upon success, it records the verified age predicate. Ordinary disclosure is not accepted as a substitute for the mandatory V9 proof in this profile.

## 3. Building the implementation

The commands below are for the Linux development environment used for the experiments. A JDK 21, the Android SDK/NDK (for the wallet), Rust/Cargo and the normal Multipaz build prerequisites are required. The current native build targets are Linux x86_64 and Android ARM64. The Android CPU must support AES, PMULL and SHA2. iOS and web do not provide this native age system.

### 3.1 Source repositories

Use the V9 revisions of both repositories, checked out as `~/longfellow-dob-only` and `~/multipaz-dob`. The current Rust bridge uses local Cargo path dependencies pointing to the modified Longfellow source. Inspect `multipaz-longfellow/rust-age/Cargo.toml` and adjust those paths if the repositories are located elsewhere. The two revisions need to be used together. The original, unmodified Longfellow repository is not sufficient to build the V9 bridge.

The circuit archive used by the native bridge is included in the source checkpoint. Building from this archive is different from regenerating the circuit. The circuit and its expected identity must be updated together if circuit regeneration is required.

### 3.2 Linux native library

```bash
cd ~/multipaz-dob/multipaz-longfellow/rust-age
cargo build --release

export MULTIPAZ_AGE_NATIVE_LIBRARY="$PWD/target/release/libzkp_age.so"
```

### 3.3 Android native library and APK

The following uses NDK 27.0.12077973, as in the tested build. Install the NDK and `cargo-ndk` if they are not already available, and adjust the SDK location if necessary.

```bash
rustup target add aarch64-linux-android
# If needed: cargo install cargo-ndk

cd ~/multipaz-dob/multipaz-longfellow/rust-age
export ANDROID_NDK_HOME="$HOME/Android/Sdk/ndk/27.0.12077973"

RUSTFLAGS="-C target-feature=+aes,+sha2 -C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-z,common-page-size=16384" \
  cargo ndk -t arm64-v8a --platform 26 \
  -o "$PWD/target/android-jniLibs" build --release

mkdir -p ../src/androidMain/jniLibs/arm64-v8a
cp target/android-jniLibs/arm64-v8a/libzkp_age.so \
  ../src/androidMain/jniLibs/arm64-v8a/

cd ~/multipaz-dob
./gradlew :samples:testapp:assembleBlueDebug
```

The APK is generated at:

```
samples/testapp/build/outputs/apk/blue/debug/testapp-blue-debug.apk
```

Copy it to the computer connected to the phone and install it with `adb install -r <path-to-apk>`. Open Multipaz TestApp and check the log:

```bash
adb logcat -d -s System.out
```

The expected registration message is `Native V9 age predicate system registered`. This confirms registration, not proof generation.

## 4. Running the wallet and verifier

### 4.1 Credential

In Multipaz TestApp, go to Document Store and select **Create Test Documents in Platform Secure Area**. Use the existing ZKP-friendly mDL and its P-256 signing credential. Alternatively, an independently issued compatible mDL can be used, provided that it contains the DOB and its issuer is trusted by the verifier. This alternative has not yet been tested with V9 on Android. There is no need to change the attributes or issuance code.

### 4.2 Verifier server

On Linux, build the native library as described in Section 3.2, then run:

```bash
cd ~/multipaz-dob
export MULTIPAZ_ENABLE_NATIVE_AGE_V9=1
export MULTIPAZ_AGE_NATIVE_LIBRARY="$PWD/multipaz-longfellow/rust-age/target/release/libzkp_age.so"

./gradlew :multipaz-verifier-server:run \
  --args="-param server_host=127.0.0.1 -param server_port=8006 -param base_url=http://127.0.0.1:8006"
```

The V9 requests use the Annex A URI-scheme protocol and the request ID `native-age-v9-N` (e.g. `native-age-v9-40`). The verifier webpage includes an experimental age-threshold control. Only a single mandatory V9 age predicate is supported per request. Other protocols are not part of this implementation.

The server is bound to localhost for development. When using a physical Android device connected to another computer, open an SSH tunnel on that computer (replace `user@linux-host` with the actual SSH destination):

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:18006:127.0.0.1:8006 user@linux-host
```

In another terminal on the computer connected to the phone:

```bash
adb reverse tcp:8006 tcp:18006
adb reverse --list
```

Open the verifier webpage in the phone's browser using `http://127.0.0.1:8006` and the configured webpage path. The path was not yet confirmed at the time of this checkpoint. Use a GET request (not HEAD) to check candidate paths `/`, `/verifier`, `/verifier/` and `/verifier.html`; inspect the server routing if necessary. From the computer running the SSH tunnel, use port 18006 instead of 8006. The test wallet permits local HTTP connections; this setup is not intended for public deployment.

In the experimental V9 section, enter an age threshold and request the proof. Select the compatible test credential and approve the presentation. Check the verifier result and the Android/server logs. Issuer trust must be validated; it should not be disabled to make the experiment work.

For the synthetic DOB 1971-09-01, on 2026-12-10, thresholds 40 and 55 should succeed, while 56 should be rejected. These are expected results, not measured Android results.

## 5. Tests

Longfellow circuit tests:

```bash
cd ~/longfellow-dob-only/rust
cargo test --release -p mdoc-zk-circuits age_ -- --nocapture
```

Native bridge tests:

```bash
cd ~/multipaz-dob/multipaz-longfellow/rust-age
cargo test --lib -- --nocapture
cargo build --release
```

Multipaz JVM age tests:

```bash
cd ~/multipaz-dob
export MULTIPAZ_AGE_NATIVE_LIBRARY="$PWD/multipaz-longfellow/rust-age/target/release/libzkp_age.so"
./gradlew :multipaz-longfellow:jvmTest --tests '*AgePredicate*'
```

The tests include calendar and threshold boundaries, leap years, namespace/digest binding, supported COSE header profiles, native calls, session handling and integrated credential presentment. The integrated Linux test generated and verified a proof using a synthetic freshly issued credential and tested a number of invalid inputs, including altered thresholds and transcripts, invalid issuer trust and replay. The proof was approximately 1 MB. The latest public verifier-session wrapper and server integration still need a full end-to-end regression run.

## 6. Current status and limitations

At this checkpoint, the Rust circuit and native implementation have been tested on Linux. An integrated JVM credential presentment and verification test has passed. The verifier server has compiled. The Android APK was built and installed on a Samsung Galaxy A56, where the V9 library was successfully loaded and the holder system registered. A standard locally generated Multipaz ZKP-friendly test mDL is available, with a DOB and P-256 device and document signer keys. The SSH and ADB forwarding have been configured. The first actual proof from this physical device has not yet been generated or verified by the server.

The supported signed MSO format is currently restricted (including the expected field order, first mDL namespace, up to 48 digest entries in that namespace and supported digest IDs/COSE headers). Compatibility with arbitrary issuer encodings, a complete soundness/security review, issuer revocation checking, performance measurements on Android and regression testing of ordinary Multipaz flows remain to be addressed. The bundled test issuer is for development only. This is an experimental implementation and is not intended for production identity verification.

The generated APK, shared libraries, Cargo target directories and local logs should not be committed. The source code, pinned circuit archive and synthetic test fixtures should be kept in the source checkpoint. The two repository revisions and the local dependency configuration need to be recorded together; a portable pinned Git dependency remains future work.

## Longfellow source revision

`9b80c596ad4d1f4de6facdcf8f0fc8befb6ef0f6`
