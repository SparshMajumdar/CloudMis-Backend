import { verifyToken } from "../utils/jwt.js";
import jwt from "jsonwebtoken";
import User from "../models/User.js";
export const protect = (req, res, next) => {
  try {
    const token =
      req.cookies?.token ||
      req.header("Authorization")?.replace("Bearer ", "");

    if (!token) return res.status(401).json({ message: "No token provided" });

    const decoded = verifyToken(token);
    req.user = decoded;
    next();
  } catch (err) {
    return res.status(401).json({ message: "Invalid or expired token" });
  }
};
/*export const protect = async (req, res, next) => {
  console.log("🟣 protect middleware triggered");

  try {
    const token = req.cookies.token || req.header("Authorization")?.replace("Bearer ", "");
    if (!token) {
      console.log("🚫 No token provided");
      return res.status(401).json({ message: "Not authorized, no token" });
    }

    // Verify the token (example using jwt)
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.user = await User.findById(decoded.id).select("-password");

    if (!req.user) {
      console.log("🚫 User not found for token");
      return res.status(401).json({ message: "User not found" });
    }

    console.log("✅ User authorized:", req.user.email);
    next();
  } catch (error) {
    console.error("❌ Auth error:", error.message);
    res.status(401).json({ message: "Not authorized" });
  }
};*/
