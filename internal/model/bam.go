package model

// BAM/DAM activity event types.
//
// These are deliberately NOT process-creation events. A BAM value records
// one executable path, one SID and one FILETIME; it carries no PID, no
// parent, no command line and no exit status, so presenting it as a
// process-creation record would claim far more than the hive contains.
const (
	EventBAMActivity = "bam_activity"
	EventDAMActivity = "dam_activity"
)
