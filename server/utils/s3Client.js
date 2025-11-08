import { S3Client, ListBucketsCommand } from "@aws-sdk/client-s3";
import dotenv from "dotenv";

dotenv.config(); // ✅ Load environment variables

// ✅ Validate required environment variables
const requiredEnvVars = [
  "AWS_ACCESS_KEY_ID",
  "AWS_SECRET_ACCESS_KEY",
  "AWS_REGION",
  "S3_BUCKET_NAME",
];
const missingVars = requiredEnvVars.filter((v) => !process.env[v]);

if (missingVars.length > 0) {
  console.error(`❌ Missing environment variables: ${missingVars.join(", ")}`);
  console.error("⚠️ Please check your .env file and restart the server.");
  process.exit(1); // Stop the server to avoid undefined AWS config
} else {
  console.log("✅ AWS environment variables loaded successfully.");
}

// ✅ Initialize AWS S3 Client (SDK v3)
const s3 = new S3Client({
  region: process.env.AWS_REGION,
  credentials: {
    accessKeyId: process.env.AWS_ACCESS_KEY_ID,
    secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY,
  },
});

// ✅ Optional sanity check (verifies if credentials and bucket are valid)
export const verifyS3Connection = async () => {
  try {
    const bucketName = process.env.S3_BUCKET_NAME;
    const result = await s3.send(new ListBucketsCommand({}));

    // Optional: check if our bucket exists in the list
    const bucketExists = result.Buckets.some(
      (b) => b.Name === bucketName
    );

    if (bucketExists) {
      console.log(`✅ S3 Client verified — bucket "${bucketName}" is accessible.`);
    } else {
      console.warn(`⚠️ Bucket "${bucketName}" not found in accessible buckets.`);
    }
  } catch (err) {
    console.error(
      "❌ Failed to connect to S3 or invalid credentials:",
      err.message
    );
  }
};

export default s3;
