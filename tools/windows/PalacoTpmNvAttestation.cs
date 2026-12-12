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
}
