import mongoose from "mongoose";

const activitySchema = new mongoose.Schema({
  awsAccountId: String,
  userId: String,
  action: String, // e.g. "Fetched new data from S3"
  timestamp: { type: Date, default: Date.now },
});

export default mongoose.model("Activity", activitySchema);
