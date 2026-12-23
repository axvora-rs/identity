use crate::model::Subject;

/// A pair of duties that must remain separated.
///
/// The pair is violated when one principal holds both duties, or when the
/// requester holds one duty and the approver holds the other.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DutyConflict {
    pub first: String,
    pub second: String,
}

impl DutyConflict {
    pub fn new(first: impl Into<String>, second: impl Into<String>) -> Self {
        Self {
            first: first.into(),
            second: second.into(),
        }
    }
}

/// Separation-of-duties rules applied to a requester and an approver.
#[derive(Clone, Debug, Default)]
pub struct SeparationOfDuties {
    conflicts: Vec<DutyConflict>,
}

impl SeparationOfDuties {
    pub fn new() -> Self {
        Self::default()
    }

    /// Declares two roles that must not be combined by one principal or split
    /// across the requester and the approver of the same action.
    pub fn conflict(mut self, first: impl Into<String>, second: impl Into<String>) -> Self {
        self.conflicts.push(DutyConflict::new(first, second));
        self
    }

    /// Returns a bounded reason when the pair violates a declared conflict.
    pub(crate) fn evaluate(&self, actor: &Subject, approver: &Subject) -> Result<(), String> {
        for conflict in &self.conflicts {
            let actor_first = actor.roles.contains(&conflict.first);
            let actor_second = actor.roles.contains(&conflict.second);
            let approver_first = approver.roles.contains(&conflict.first);
            let approver_second = approver.roles.contains(&conflict.second);

            if actor_first && actor_second {
                return Err(format!(
                    "actor holds conflicting duties `{}` and `{}`",
                    conflict.first, conflict.second
                ));
            }
            if approver_first && approver_second {
                return Err(format!(
                    "approver holds conflicting duties `{}` and `{}`",
                    conflict.first, conflict.second
                ));
            }
            if (actor_first && approver_second) || (actor_second && approver_first) {
                return Err(format!(
                    "separation of duties violated between `{}` and `{}`",
                    conflict.first, conflict.second
                ));
            }
        }
        Ok(())
    }
}
