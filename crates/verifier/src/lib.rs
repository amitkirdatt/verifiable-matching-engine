//! Independent verifier: replays an input log, audits every event, and
//! checks every signed commit against the replay.

pub mod audit;
pub mod sim;
pub mod verify;
