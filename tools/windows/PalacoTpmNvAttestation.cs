using System;
using System.Security.Cryptography;
using System.Globalization;
namespace Palaco.WindowsTpm {
    // All policy inputs must be authenticated/provisioned outside the evidence.
    public sealed class NvAttestationPolicy {
        internal readonly byte[] Signer, NvName, Challenge, Modulus;
        internal readonly ulong Minimum;
        internal readonly uint ResetCount, RestartCount;
        public NvAttestationPolicy(byte[] signer, byte[] nvName, byte[] challenge,
            byte[] modulus, ulong minimum, uint resetCount, uint restartCount) {
            ValidateName(signer); ValidateName(nvName);
            if (challenge == null || challenge.Length != 32)
                throw new ArgumentException("CHALLENGE_32_BYTES_REQUIRED");
            bool nonzero = false;
            foreach (byte value in challenge) nonzero |= value != 0;
            if (!nonzero) throw new ArgumentException("NONZERO_CHALLENGE_REQUIRED");
            if (modulus == null || modulus.Length != 256 || (modulus[0] & 0x80) == 0)
                throw new ArgumentException("RSA_2048_MODULUS_REQUIRED");
            Signer = (byte[])signer.Clone(); NvName = (byte[])nvName.Clone();
            Challenge = (byte[])challenge.Clone(); Modulus = (byte[])modulus.Clone();
            Minimum = minimum; ResetCount = resetCount; RestartCount = restartCount;
        }
        private static void ValidateName(byte[] name) {
            if (name == null || name.Length != 34 || name[0] != 0 || name[1] != 0x0b)
                throw new ArgumentException("SHA256_NAME_REQUIRED");
        }
    }
    public sealed class NvAttestationReview {
        public readonly string CounterDecimal;
        public bool SignatureValidUnderPinnedKey { get { return true; } }
        public bool ChallengeBound { get { return true; } }
        public bool ChallengeReplayReserved { get { return false; } }
        public bool DeviceProvenanceVerified { get { return false; } }
        public bool AntiRollbackVerified { get { return false; } }
        public bool RuntimeAuthorized { get { return false; } }
        internal NvAttestationReview(ulong counter) {
            CounterDecimal = counter.ToString(CultureInfo.InvariantCulture);
        }
    }
    // Verifies raw TPMS_ATTEST, not its outer TPM2B size or an NV_Read response.
    public static class NvAttestationVerifier {
        public static NvAttestationReview Verify(byte[] attestation, byte[] signature,
            NvAttestationPolicy policy) {
            if (policy == null) throw new ArgumentException("INDEPENDENT_POLICY_REQUIRED");
            if (attestation == null || attestation.Length != 149 ||
                signature == null || signature.Length != 262)
                throw new ArgumentException("UNSUPPORTED_ATTESTATION_OR_SIGNATURE_SIZE");
            byte[] message = (byte[])attestation.Clone();
            byte[] encodedSignature = (byte[])signature.Clone();
            if (U32(message, 0) != 0xff544347 || U16(message, 4) != 0x8014 ||
                U16(message, 6) != 34 || U16(message, 42) != 32 ||
                U16(message, 101) != 34 || U16(message, 137) != 0 ||
                U16(message, 139) != 8)
                throw new ArgumentException("INVALID_NV_COUNTER_ATTESTATION");
            EqualAt(message, 8, policy.Signer, "QUALIFIED_SIGNER_MISMATCH");
            EqualAt(message, 44, policy.Challenge, "CHALLENGE_MISMATCH");
            EqualAt(message, 103, policy.NvName, "NV_NAME_MISMATCH");
            if (message[92] != 1 || U32(message, 84) != policy.ResetCount ||
                U32(message, 88) != policy.RestartCount)
                throw new ArgumentException("CLOCK_SAFETY_OR_LIFECYCLE_MISMATCH");
            ulong counter = U64(message, 141);
            if (counter < policy.Minimum) throw new ArgumentException("COUNTER_BELOW_FLOOR");
            if (U16(encodedSignature, 0) != 0x0014 ||
                U16(encodedSignature, 2) != 0x000b || U16(encodedSignature, 4) != 256)
                throw new ArgumentException("RSASSA_SHA256_REQUIRED");
            byte[] rawSignature = new byte[256];
            Array.Copy(encodedSignature, 6, rawSignature, 0, 256);
            using (RSA rsa = RSA.Create()) {
                rsa.ImportParameters(new RSAParameters {
                    Modulus = (byte[])policy.Modulus.Clone(), Exponent = new byte[] {1, 0, 1}
                });
                if (!rsa.VerifyData(message, rawSignature, HashAlgorithmName.SHA256,
                    RSASignaturePadding.Pkcs1))
                    throw new ArgumentException("SIGNATURE_INVALID");
            }
            return new NvAttestationReview(counter);
        }
        private static void EqualAt(byte[] data, int offset, byte[] expected, string error) {
            for (int i = 0; i < expected.Length; i++)
                if (data[offset + i] != expected[i]) throw new ArgumentException(error);
        }
        private static int U16(byte[] b, int p) { return (b[p] << 8) | b[p + 1]; }
        private static uint U32(byte[] b, int p) {
            return ((uint)b[p] << 24) | ((uint)b[p + 1] << 16) | ((uint)b[p + 2] << 8) | b[p + 3];
        }
        private static ulong U64(byte[] b, int p) {
            ulong value = 0;
            for (int i = 0; i < 8; i++) value = (value << 8) | b[p + i];
            return value;
        }
    }

    public sealed class IssuedNvChallenge {
        public readonly string Id;
        public readonly string ChallengeHex;
        public readonly NvAttestationPolicy Policy;
        internal IssuedNvChallenge(string id, byte[] challenge, NvAttestationPolicy policy) {
            Id = id; ChallengeHex = NvChallengeLedger.Hex(challenge); Policy = policy;
        }
    }
    public sealed class LocallyConsumedNvReview {
        public readonly string CounterDecimal;
        public readonly string ChallengeId;
        public bool ChallengeConsumedInLocalLedger { get { return true; } }
        public bool LedgerRollbackProtectionVerified { get { return false; } }
        public bool DeviceProvenanceVerified { get { return false; } }
        public bool AntiRollbackVerified { get { return false; } }
        public bool RuntimeAuthorized { get { return false; } }
        internal LocallyConsumedNvReview(string counter, string id) {
            CounterDecimal = counter; ChallengeId = id;
        }
    }
    // Local file ledger only. No deletion, implicit reissue or overwrite API.
    public static class NvChallengeLedger {
        public static IssuedNvChallenge Issue(string directory, NvAttestationPolicy template) {
            string root = Root(directory);
            if (template == null) throw new ArgumentException("INDEPENDENT_POLICY_REQUIRED");
            byte[] challenge = new byte[32];
            using (RandomNumberGenerator random = RandomNumberGenerator.Create()) random.GetBytes(challenge);
            NvAttestationPolicy policy = new NvAttestationPolicy(template.Signer, template.NvName,
                challenge, template.Modulus, template.Minimum, template.ResetCount, template.RestartCount);
            string id = Id(challenge);
            byte[] payload = Join(System.Text.Encoding.ASCII.GetBytes("PLNVISS1"), challenge, PolicyHash(policy));
            byte[] frame = Join(payload, Hash(payload));
            WriteNew(System.IO.Path.Combine(root, "issue_" + id + ".bin"), frame);
            return new IssuedNvChallenge(id, challenge, policy);
        }

        public static LocallyConsumedNvReview VerifyAndConsume(string directory,
            byte[] attestation, byte[] signature, NvAttestationPolicy policy) {
            string root = Root(directory);
            if (policy == null) throw new ArgumentException("INDEPENDENT_POLICY_REQUIRED");
            // Snapshot exact evidence once for both verification and receipt binding.
            byte[] message = attestation == null ? null : (byte[])attestation.Clone();
            byte[] signed = signature == null ? null : (byte[])signature.Clone();
            NvAttestationReview review = NvAttestationVerifier.Verify(message, signed, policy);
            string id = Id(policy.Challenge);
            byte[] issued = ReadExact(System.IO.Path.Combine(root, "issue_" + id + ".bin"), 104);
            byte[] payload = Join(System.Text.Encoding.ASCII.GetBytes("PLNVISS1"), policy.Challenge, PolicyHash(policy));
            if (!Equal(issued, Join(payload, Hash(payload))))
                throw new InvalidOperationException("ISSUED_CHALLENGE_POLICY_MISMATCH");
            byte[] evidenceHash = Hash(Join(System.Text.Encoding.ASCII.GetBytes("PALACO-NV063-EVIDENCE-v1"),
                message, signed));
            byte[] spentPayload = Join(System.Text.Encoding.ASCII.GetBytes("PLNVUSE1"),
                Hash(policy.Challenge), PolicyHash(policy), evidenceHash);
            byte[] spent = Join(spentPayload, Hash(spentPayload));
            string spentPath = System.IO.Path.Combine(root, "spent_" + id + ".bin");
            // CreateNew is the single-winner reservation. A failed/partial write
            // stays present and blocks replay; never delete it automatically.
            WriteNew(spentPath, spent);
            if (!Equal(ReadExact(spentPath, 136), spent))
                throw new InvalidOperationException("CONSUMPTION_READBACK_MISMATCH");
            return new LocallyConsumedNvReview(review.CounterDecimal, id);
        }

        private static byte[] PolicyHash(NvAttestationPolicy policy) {
            byte[] numbers = new byte[16];
            ulong minimum = policy.Minimum;
            for (int i = 7; i >= 0; i--) { numbers[i] = (byte)minimum; minimum >>= 8; }
            uint reset = policy.ResetCount, restart = policy.RestartCount;
            for (int i = 3; i >= 0; i--) {
                numbers[8 + i] = (byte)reset; reset >>= 8;
                numbers[12 + i] = (byte)restart; restart >>= 8;
            }
            return Hash(Join(System.Text.Encoding.ASCII.GetBytes("PALACO-NV063-POLICY-v1"),
                policy.Signer, policy.NvName, policy.Challenge, policy.Modulus, numbers));
        }
        private static string Root(string directory) {
            if (String.IsNullOrWhiteSpace(directory)) throw new ArgumentException("LEDGER_DIRECTORY_REQUIRED");
            string root = System.IO.Path.GetFullPath(directory);
            if (root.StartsWith(@"\\") || !System.IO.Directory.Exists(root) ||
                (System.IO.File.GetAttributes(root) & System.IO.FileAttributes.ReparsePoint) != 0)
                throw new ArgumentException("EXISTING_LOCAL_NON_REPARSE_LEDGER_REQUIRED");
            return root;
        }
        private static void WriteNew(string path, byte[] frame) {
            using (System.IO.FileStream file = new System.IO.FileStream(path,
                System.IO.FileMode.CreateNew, System.IO.FileAccess.Write, System.IO.FileShare.None)) {
                file.Write(frame, 0, frame.Length);
                file.Flush(true);
            }
        }
        private static byte[] ReadExact(string path, int size) {
            if ((System.IO.File.GetAttributes(path) & System.IO.FileAttributes.ReparsePoint) != 0)
                throw new ArgumentException("REPARSE_RECORD_DENIED");
            using (System.IO.FileStream file = new System.IO.FileStream(path,
                System.IO.FileMode.Open, System.IO.FileAccess.Read, System.IO.FileShare.Read)) {
                if (file.Length != size) throw new ArgumentException("INVALID_LEDGER_RECORD_SIZE");
                byte[] bytes = new byte[size]; int offset = 0;
                while (offset < size) {
                    int read = file.Read(bytes, offset, size - offset);
                    if (read == 0) throw new ArgumentException("INCOMPLETE_LEDGER_RECORD");
                    offset += read;
                }
                if (file.ReadByte() != -1) throw new ArgumentException("EXTENDED_LEDGER_RECORD");
                return bytes;
            }
        }
        private static string Id(byte[] challenge) { return Hex(Hash(challenge)); }
        internal static string Hex(byte[] value) {
            return BitConverter.ToString(value).Replace("-", "").ToLowerInvariant();
        }
        private static byte[] Hash(byte[] bytes) {
            using (SHA256 sha = SHA256.Create()) return sha.ComputeHash(bytes);
        }
        private static byte[] Join(params byte[][] arrays) {
            int length = 0;
            foreach (byte[] bytes in arrays) length = checked(length + bytes.Length);
            byte[] output = new byte[length]; int position = 0;
            foreach (byte[] bytes in arrays) {
                Array.Copy(bytes, 0, output, position, bytes.Length); position += bytes.Length;
            }
            return output;
        }
        private static bool Equal(byte[] left, byte[] right) {
            if (left.Length != right.Length) return false;
            for (int i = 0; i < left.Length; i++) if (left[i] != right[i]) return false;
            return true;
        }
    }
}
