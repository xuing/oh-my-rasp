package io.dataease.license.utils;

/** Stands for the class of DataEase that knows whether somebody has paid for it. */
public final class LicenseUtil {
  public static boolean valid;

  private LicenseUtil() {}

  public static boolean licenseValid() {
    return valid;
  }
}
