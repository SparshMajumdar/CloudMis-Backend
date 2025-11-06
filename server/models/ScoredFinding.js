import mongoose from "mongoose";

const findingSchema = new mongoose.Schema({
  awsAccountId: String,
  resourceId: String,
  resourceType: String,
  vulnerabilityType: String,
  severityLabel: String,
  cvssScore: Number,
  detectedAt: Date,
});

export default mongoose.model("ScoredFinding", findingSchema);
