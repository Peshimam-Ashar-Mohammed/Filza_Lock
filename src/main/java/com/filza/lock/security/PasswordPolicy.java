package com.filza.lock.security;

import java.util.Arrays;

public final class PasswordPolicy {
    public static final int MIN_LENGTH = 6;

    public enum Strength {
        EMPTY(0, "Empty"),
        WEAK(1, "Weak"),
        FAIR(2, "Fair"),
        GOOD(3, "Good"),
        STRONG(4, "Strong");

        private final int score;
        private final String label;

        Strength(int score, String label) {
            this.score = score;
            this.label = label;
        }

        public int getScore() {
            return score;
        }

        public String getLabel() {
            return label;
        }
    }

    private PasswordPolicy() {}

    public static String validate(char[] password, char[] confirmation) {
        if (password == null || password.length == 0) {
            return "PIN or password cannot be empty.";
        }
        if (password.length < MIN_LENGTH) {
            return "PIN or password must be at least " + MIN_LENGTH + " characters long.";
        }
        if (confirmation != null && !Arrays.equals(password, confirmation)) {
            return "PINs / passwords do not match.";
        }
        return null;
    }

    public static Strength evaluateStrength(char[] password) {
        if (password == null || password.length == 0) {
            return Strength.EMPTY;
        }
        boolean hasLower = false;
        boolean hasUpper = false;
        boolean hasDigit = false;
        boolean hasSymbol = false;
        for (char c : password) {
            if (Character.isLowerCase(c)) hasLower = true;
            else if (Character.isUpperCase(c)) hasUpper = true;
            else if (Character.isDigit(c)) hasDigit = true;
            else hasSymbol = true;
        }
        int categories = (hasLower ? 1 : 0) + (hasUpper ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSymbol ? 1 : 0);
        int len = password.length;

        int points = 0;
        if (len >= 6) points++;
        if (len >= 8) points++;
        if (len >= 12) points++;
        if (len >= 16) points++;
        if (categories >= 2) points++;
        if (categories >= 3) points++;
        if (categories == 4) points++;

        if (len < 6 || points <= 1) return Strength.WEAK;
        if (points <= 2) return Strength.FAIR;
        if (points <= 4) return Strength.GOOD;
        return Strength.STRONG;
    }
}
