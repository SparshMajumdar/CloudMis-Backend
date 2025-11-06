import express from "express";
import {
  register,
  login,
  getProfile,
  logout,
} from "../controllers/authController.js";
import { protect } from "../middlewares/authMiddleware.js";
import User from "../models/User.js";

const router = express.Router();

// ==============================
// @route   POST /api/auth/register
// @desc    Register a new user
// @access  Public
// ==============================
router.post("/register", register);

// ==============================
// @route   POST /api/auth/login
// @desc    Login user and return JWT
// @access  Public
// ==============================
router.post("/login", login);

// ==============================
// @route   GET /api/auth/me
// @desc    Get logged-in user profile
// @access  Private
// ==============================
router.get("/me", protect, getProfile);

// ==============================
// @route   POST /api/auth/logout
// @desc    Logout user (clear token cookie)
// @access  Private
// ==============================
router.post("/logout", logout);

// ==============================
// @route   PUT /api/auth/settings
// @desc    Update user settings (full name, organization, etc.)
// @access  Private
// ==============================
router.put("/settings", protect, async (req, res) => {
  try {
    const { fullName, organization } = req.body;

    // Ensure user exists
    const user = await User.findById(req.user.id);
    if (!user) {
      return res.status(404).json({ message: "User not found" });
    }

    // Update profile fields
    if (fullName) user.fullName = fullName;
    if (organization) user.organization = organization;

    await user.save();

    res.status(200).json({
      message: "Settings updated successfully",
      user: {
        fullName: user.fullName,
        email: user.email,
        organization: user.organization,
        awsAccountId: user.awsAccountId,
      },
    });
  } catch (error) {
    console.error("Settings Update Error:", error);
    res.status(500).json({ message: "Failed to update settings." });
  }
});

export default router;
