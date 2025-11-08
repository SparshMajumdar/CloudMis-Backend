import express from "express";
import { ListObjectsV2Command, GetObjectCommand } from "@aws-sdk/client-s3";
import s3 from "../utils/s3Client.js";
import { analyzeCVSSData } from "../utils/cvssScoring.js";
import { protect } from "../middlewares/authMiddleware.js";
import User from "../models/User.js";
import ScoredFinding from "../models/ScoredFinding.js";
import Activity from "../models/Activity.js";

const router = express.Router();

/* =========================================================
   1️⃣ GET /api/aws/fetch-data
   Fetch all JSON/JSONL files from "reports/" folder in S3,
   combine them, analyze using CVSS, store in MongoDB, and log.
========================================================= */
router.get("/fetch-data", protect, async (req, res) => {
    try {
        // ✅ 1. Get logged-in user's AWS Account
        const user = await User.findById(req.user.id);
        if (!user) return res.status(404).json({ message: "User not found" });

        const awsAccountId = user.awsAccountId;
        const bucket = process.env.S3_BUCKET_NAME;

        // ✅ 2. List all files under the "reports/" folder
        const listCommand = new ListObjectsV2Command({
            Bucket: bucket,
            Prefix: "reports/", // ✅ get everything under reports/
        });

        const listed = await s3.send(listCommand);
        if (!listed.Contents || listed.Contents.length === 0) {
            return res.status(404).json({
                message: "No files found in your S3 'reports/' folder.",
            });
        }

        console.log("📂 Files found:", listed.Contents.map((obj) => obj.Key));

        // ✅ 3. Filter only .json and .jsonl files
        const jsonFiles = listed.Contents.filter(
            (obj) => obj.Key.endsWith(".json") || obj.Key.endsWith(".jsonl")
        );

        if (jsonFiles.length === 0) {
            return res.status(404).json({
                message: "No JSON or JSONL files found in your S3 'reports/' folder.",
            });
        }

        // ✅ 4. Fetch and combine all JSON/JSONL data
        let combinedData = [];
        for (const file of jsonFiles) {
            try {
                const getCommand = new GetObjectCommand({
                    Bucket: bucket,
                    Key: file.Key,
                });

                const data = await s3.send(getCommand);
                const body = await data.Body.transformToString("utf-8");

                // Handle both .json and .jsonl formats
                const fileData = file.Key.endsWith(".jsonl")
                    ? body
                        .split("\n")
                        .filter((line) => line.trim() !== "")
                        .map((line) => JSON.parse(line))
                    : JSON.parse(body);

                // Combine into one dataset
                combinedData.push(...(Array.isArray(fileData) ? fileData : [fileData]));

                console.log(`✅ Loaded file: ${file.Key} (${fileData.length} records)`);
            } catch (err) {
                console.error(`❌ Failed to fetch ${file.Key}:`, err.message);
            }
        }

        if (combinedData.length === 0) {
            return res.status(404).json({
                message: "No valid JSON/JSONL data could be loaded from S3.",
            });
        }

        console.log(`📊 Total records combined: ${combinedData.length}`);

        // ✅ 5. Analyze and apply CVSS scoring
        const scoredData = analyzeCVSSData(combinedData);

        // ✅ 6. Replace old findings with new ones in MongoDB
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

        // ✅ 7. Log activity
        await Activity.create({
            awsAccountId,
            userId: req.user.id,
            action: `Fetched and analyzed ${jsonFiles.length} JSON/JSONL report files from S3.`,
        });

        // ✅ 8. Send response
        res.status(200).json({
            message: `Fetched and analyzed ${jsonFiles.length} files successfully.`,
            awsAccountId,
            totalFiles: jsonFiles.length,
            totalFindings: scoredData.length,
            scoredData,
        });
    } catch (error) {
        console.error("S3 Fetch Error:", error);
        if (error.name === "NoSuchKey" || error.$metadata?.httpStatusCode === 404) {
            res.status(404).json({
                message: "No reports found in the S3 'reports/' folder.",
            });
        } else {
            res.status(500).json({
                message: "Error fetching or processing AWS data.",
                error: error.message,
            });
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
