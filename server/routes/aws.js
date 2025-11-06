import express from "express";
import s3 from "../utils/s3Client.js";
import { analyzeCVSSData } from "../utils/cvssScoring.js";
import { protect } from "../middlewares/authMiddleware.js";
import User from "../models/User.js";
import ScoredFinding from "../models/ScoredFinding.js";
import Activity from "../models/Activity.js"; // ✅ new model

const router = express.Router();

/* =========================================================
   1️⃣ GET /api/aws/fetch-data
   Fetch feature-engineered data from S3, apply CVSS scoring,
   save to MongoDB, and log user activity
========================================================= */
router.get("/fetch-data", protect, async (req, res) => {
    try {
        // ✅ 1. Get logged-in user's AWS Account
        const user = await User.findById(req.user.id);
        if (!user) return res.status(404).json({ message: "User not found" });

        const awsAccountId = user.awsAccountId;
        const key = `${awsAccountId}/feature_engineered_data.json`;

        // ✅ 2. Fetch feature-engineered data from S3
        const params = {
            Bucket: process.env.S3_BUCKET_NAME,
            Key: key,
        };

        const data = await s3.getObject(params).promise();
        const jsonData = JSON.parse(data.Body.toString("utf-8"));

        // ✅ 3. Analyze and apply CVSS scoring
        const scoredData = analyzeCVSSData(jsonData);

        // ✅ 4. Replace old findings with new data
        await ScoredFinding.deleteMany({ awsAccountId });
        await ScoredFinding.insertMany(
            scoredData.map((i) => ({
                awsAccountId,
                resourceId: i.resourceId,
                resourceType: i.resourceType,
                vulnerabilityType: i.vulnerabilityType,
                severityLabel: i.severityLabel,
                cvssScore: i.cvssScore,
                detectedAt: new Date(),
            }))
        );

        // ✅ 5. Log activity for audit tracking
        await Activity.create({
            awsAccountId,
            userId: req.user.id,
            action: "Fetched and analyzed new AWS S3 feature-engineered data",
        });

        // ✅ 6. Send response
        res.status(200).json({
            message: "AWS feature-engineered data fetched and analyzed successfully",
            awsAccountId,
            totalFindings: scoredData.length,
            scoredData,
        });
    } catch (error) {
        console.error("S3 Fetch Error:", error);
        if (error.code === "NoSuchKey") {
            res
                .status(404)
                .json({ message: "No feature_engineered_data.json found in your S3 bucket." });
        } else {
            res.status(500).json({ message: "Error fetching or processing AWS data." });
        }
    }
});

/* =========================================================
   2️⃣ GET /api/aws/findings
   Retrieve all stored misconfigurations from MongoDB
========================================================= */
router.get("/findings", protect, async (req, res) => {
    try {
        const user = await User.findById(req.user.id);
        if (!user) return res.status(404).json({ message: "User not found" });

        const findings = await ScoredFinding.find({
            awsAccountId: user.awsAccountId,
        }).sort({ detectedAt: -1 });

        res.status(200).json(findings);
    } catch (error) {
        console.error("Error fetching findings:", error);
        res.status(500).json({ message: "Failed to retrieve findings." });
    }
});

/* =========================================================
   3️⃣ GET /api/aws/activity
   Retrieve recent activity logs for the logged-in user
========================================================= */
router.get("/activity", protect, async (req, res) => {
    try {
        const user = await User.findById(req.user.id);
        if (!user) return res.status(404).json({ message: "User not found" });

        const logs = await Activity.find({ awsAccountId: user.awsAccountId })
            .sort({ timestamp: -1 })
            .limit(50);

        res.status(200).json(logs);
    } catch (error) {
        console.error("Error fetching activity logs:", error);
        res.status(500).json({ message: "Failed to load activity logs." });
    }
});

export default router;
