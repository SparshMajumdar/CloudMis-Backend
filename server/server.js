import express from "express";
import dotenv from "dotenv";
import cors from "cors";
import cookieParser from "cookie-parser";
import helmet from "helmet";
import connectDB from "./config/db.js";
import authRoutes from "./routes/auth.js";
import rateLimiter from "./middlewares/rateLimiter.js";
import awsRoutes from "./routes/aws.js"; // ✅ Import stays here

// Load environment variables
dotenv.config();

// Initialize express
const app = express();

// Connect to database
connectDB();

// Middleware
app.use(helmet());
app.use(express.json());
app.use(cookieParser());
app.use(
  cors({
    origin: process.env.CORS_ORIGIN || "http://localhost:3000", // default fallback
    credentials: true, // allow cookies from frontend
  })
);
app.use(rateLimiter);

// ✅ Routes (moved below the app initialization)
app.use("/api/auth", authRoutes);
app.use("/api/aws", awsRoutes); // ✅ Correct place now

// Default test route
app.get("/", (req, res) => {
  res.json({ message: "CloudMIS backend running successfully 🚀" });
});

// Start server
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`✅ Server running on port ${PORT}`));
