package io.ohmyrasp.agent.asm;

/**
 * What a program decrypts, which a client may have encrypted for it, and what it signs, which shows whether its secret is a
 * published one.
 */
final class CipherHookModule extends HookTable {
  private static final String ALL = "afterCipher([B[B)V";
  private static final String PART = "afterCipher([B[BII)V";

  CipherHookModule() {
    after("javax/crypto/Cipher.doFinal([B)[B", ALL, RESULT, 0);
    after("javax/crypto/Cipher.doFinal([BII)[B", PART, RESULT, 0, 1, 2);
    // Many programs call this one by itself, because the platform does not know the cipher.
    after("*/crypto/engines/SM2Engine.processBlock([BII)[B", PART, RESULT, 0, 1, 2);

    before("javax/crypto/Mac.init(Ljava/security/Key;)V", "beforeSign(Ljava/lang/Object;Ljava/security/Key;)V", THIS, 0);
    before("javax/crypto/Mac.init(Ljava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V", "beforeSign(Ljava/lang/Object;Ljava/security/Key;)V", THIS, 0);
    after("javax/crypto/Mac.doFinal()[B", "afterSign([BLjava/lang/Object;)V", RESULT, THIS);
  }
}
