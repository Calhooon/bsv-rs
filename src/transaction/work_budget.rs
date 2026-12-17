//! Local work policy shared by whole-transaction and streaming verification.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::script::NotJudgedCause;

/// Optional work bounds for each input, for each unproven transaction and for
/// the whole verification.
///
/// All three bounds default to `None`. Units are those of
/// [`crate::script::Spend::work_spent`]: reached opcodes and bytes hashed.
/// The transaction total is charged after each input, in input order, and the
/// stream total with it; the stream total never starts again at a
/// transaction. These
/// are local evaluator policies, never consensus rules or elapsed-time bounds.
///
/// Construct a policy with [`Self::new`] and its field setters; fields remain
/// readable, and destructuring outside this crate requires `..`. No struct
/// expression builds one there, a functional update that names no field
/// included:
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::transaction::WorkBudget) -> bsv_rs::transaction::WorkBudget {
///     bsv_rs::transaction::WorkBudget { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::transaction::WorkBudget) -> bsv_rs::transaction::WorkBudget {
///     value
/// }
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct WorkBudget {
    /// Maximum work charged within one input; `None` leaves it unbounded.
    pub per_input: Option<u64>,
    /// Maximum total work charged across one transaction's inputs.
    pub per_transaction: Option<u64>,
    /// Maximum total work charged across every unproven transaction one
    /// verification runs: a stream verifier's whole BEEF, or
    /// `Transaction::verify`'s whole walk of unproven ancestry.
    pub per_stream: Option<u64>,
}

crate::util::non_exhaustive::assert_no_drop!(WorkBudget, bsv_rs::transaction::WorkBudget);

impl WorkBudget {
    /// Creates a local work policy with every bound unbounded.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            per_input: None,
            per_transaction: None,
            per_stream: None,
        }
    }

    /// Sets the local per-input work bound.
    #[must_use]
    pub const fn with_per_input(mut self, limit: Option<u64>) -> Self {
        self.per_input = limit;
        self
    }

    /// Sets the local work bound across each transaction's inputs.
    #[must_use]
    pub const fn with_per_transaction(mut self, limit: Option<u64>) -> Self {
        self.per_transaction = limit;
        self
    }

    /// Sets the local work bound across every unproven transaction of one
    /// verification.
    #[must_use]
    pub const fn with_per_stream(mut self, limit: Option<u64>) -> Self {
        self.per_stream = limit;
        self
    }

    pub(super) const NONE: Self = Self::new();

    // A transaction or stream bound alone still needs the interpreter's
    // existing counter.
    pub(super) fn input_limit(self) -> Option<u64> {
        self.per_input
            .or_else(|| self.per_transaction.or(self.per_stream).map(|_| u64::MAX))
    }

    // The charge rule's one implementation: the work is added, saturating at
    // `u64::MAX`, before the bound is read; a sum past `u64::MAX` crosses any
    // bound. Answers the limit crossed.
    fn add(limit: Option<u64>, total: &mut u64, work: u64) -> Option<u64> {
        let next = total.checked_add(work);
        *total = next.unwrap_or(u64::MAX);
        limit.filter(|limit| next.is_none() || *total > *limit)
    }

    /// Charges one input's work to a transaction's running total: the
    /// per-transaction rule's one implementation (#567).
    ///
    /// `total` is the caller's running sum for one transaction, starting at
    /// zero; `input` is the input's index in that transaction; `work` is what
    /// the input spent, in [`crate::script::Spend::work_spent`]'s units. Call
    /// it once per judged input, after the input runs, in the transaction's
    /// input order. The work is added (saturating at `u64::MAX`) before the
    /// bound is read, so `total` holds the charged sum even on a refusal. A
    /// total above [`Self::per_transaction`], or a sum past `u64::MAX` under
    /// any bound, is [`NotJudgedCause::TransactionWorkBudgetExceeded`] naming
    /// this `input`, the `limit` and the `total`; with no transaction bound it
    /// always answers `Ok(())`.
    ///
    /// [`Self::per_input`] is not read here: an input over its own bound is
    /// refused by the interpreter while it runs
    /// ([`NotJudgedCause::WorkBudgetExceeded`]), before its work reaches the
    /// total. [`crate::transaction::Transaction::verify_with_work_budgets`] and
    /// both stream verifiers call this method, so a host that runs each input
    /// itself charges the same rule and answers the same cause.
    ///
    /// ```
    /// use bsv_rs::script::NotJudgedCause;
    /// use bsv_rs::transaction::WorkBudget;
    ///
    /// let budget = WorkBudget::new().with_per_transaction(Some(70));
    /// let mut total = 0;
    /// assert_eq!(budget.charge(&mut total, 0, 68), Ok(()));
    /// assert_eq!(
    ///     budget.charge(&mut total, 1, 6),
    ///     Err(NotJudgedCause::TransactionWorkBudgetExceeded { input: 1, limit: 70, total: 74 })
    /// );
    /// assert_eq!(total, 74);
    /// ```
    ///
    /// # Errors
    ///
    /// `NotJudgedCause::TransactionWorkBudgetExceeded`, naming `input`, the
    /// limit and the total, when a per-transaction limit is set and the total
    /// passes it or overflows.
    pub fn charge(self, total: &mut u64, input: u32, work: u64) -> Result<(), NotJudgedCause> {
        match Self::add(self.per_transaction, total, work) {
            Some(limit) => Err(NotJudgedCause::TransactionWorkBudgetExceeded {
                input,
                limit,
                total: *total,
            }),
            None => Ok(()),
        }
    }

    /// Charges one input's work to its transaction's running total and to the
    /// verification's running total by [`Self::charge`]'s rule (#1724).
    ///
    /// `transaction_total` is [`Self::charge`]'s `total`, starting at zero at
    /// each transaction; `stream_total` starts at zero once, for the whole
    /// verification, and is never reset. Both totals are charged, saturating,
    /// even on a refusal. A transaction total past its bound answers
    /// [`NotJudgedCause::TransactionWorkBudgetExceeded`] first; otherwise a
    /// stream total above [`Self::per_stream`], or past `u64::MAX` under it,
    /// is [`NotJudgedCause::StreamWorkBudgetExceeded`] naming this `input`,
    /// the `limit` and the stream `total`. Both stream verifiers and
    /// [`crate::transaction::Transaction::verify_with_work_budgets`] call this
    /// method.
    ///
    /// ```
    /// use bsv_rs::script::NotJudgedCause;
    /// use bsv_rs::transaction::WorkBudget;
    ///
    /// let budget = WorkBudget::new().with_per_transaction(Some(70)).with_per_stream(Some(100));
    /// let (mut transaction, mut stream) = (0, 0);
    /// assert_eq!(budget.charge_stream(&mut transaction, &mut stream, 0, 68), Ok(()));
    /// // The next transaction's total starts again; the stream's does not.
    /// transaction = 0;
    /// assert_eq!(
    ///     budget.charge_stream(&mut transaction, &mut stream, 0, 40),
    ///     Err(NotJudgedCause::StreamWorkBudgetExceeded { input: 0, limit: 100, total: 108 })
    /// );
    /// assert_eq!((transaction, stream), (40, 108));
    /// ```
    ///
    /// # Errors
    ///
    /// [`Self::charge`]'s, then `NotJudgedCause::StreamWorkBudgetExceeded`
    /// when a per-stream limit is set and the stream total passes it or
    /// overflows.
    pub fn charge_stream(
        self,
        transaction_total: &mut u64,
        stream_total: &mut u64,
        input: u32,
        work: u64,
    ) -> Result<(), NotJudgedCause> {
        let transaction = self.charge(transaction_total, input, work);
        let stream = match Self::add(self.per_stream, stream_total, work) {
            Some(limit) => Err(NotJudgedCause::StreamWorkBudgetExceeded {
                input,
                limit,
                total: *stream_total,
            }),
            None => Ok(()),
        };
        transaction.and(stream)
    }
}

/// The setter of the one-input door's answer (#843; here beside the unit it
/// counts in, `spending.rs` being at its line bound): an answer is built by
/// the door alone, and a caller that holds one may restate its work.
impl super::InputVerified {
    /// This answer with its work restated as `work_spent`.
    #[must_use]
    pub const fn with_work_spent(mut self, work_spent: u64) -> Self {
        self.work_spent = work_spent;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_transaction_total_cannot_wrap_back_inside_its_budget() {
        let policy = WorkBudget::default().with_per_transaction(Some(u64::MAX));
        let mut total = u64::MAX - 1;
        assert_eq!(policy.charge(&mut total, 0, 1), Ok(()));
        assert_eq!(
            policy.charge(&mut total, 1, 1),
            Err(NotJudgedCause::TransactionWorkBudgetExceeded {
                input: 1,
                limit: u64::MAX,
                total: u64::MAX,
            })
        );
    }

    #[test]
    fn a_per_input_bound_alone_never_refuses_through_charge_567() {
        let policy = WorkBudget::new().with_per_input(Some(1));
        let mut total = 0;
        assert_eq!(policy.charge(&mut total, 0, 68), Ok(()));
        assert_eq!(policy.charge(&mut total, 1, u64::MAX), Ok(()));
        assert_eq!(total, u64::MAX);
    }

    #[test]
    fn a_stream_total_cannot_wrap_back_inside_its_budget_1724() {
        let policy = WorkBudget::new().with_per_stream(Some(u64::MAX));
        let (mut transaction, mut stream) = (0, u64::MAX - 1);
        assert_eq!(
            policy.charge_stream(&mut transaction, &mut stream, 0, 1),
            Ok(())
        );
        assert_eq!(
            policy.charge_stream(&mut transaction, &mut stream, 1, 1),
            Err(NotJudgedCause::StreamWorkBudgetExceeded {
                input: 1,
                limit: u64::MAX,
                total: u64::MAX,
            })
        );
        assert_eq!(transaction, 2);
    }

    #[test]
    fn the_transaction_cause_comes_first_when_both_totals_cross_1724() {
        let policy = WorkBudget::new()
            .with_per_transaction(Some(5))
            .with_per_stream(Some(5));
        let (mut transaction, mut stream) = (0, 0);
        assert_eq!(
            policy.charge_stream(&mut transaction, &mut stream, 0, 6),
            Err(NotJudgedCause::TransactionWorkBudgetExceeded {
                input: 0,
                limit: 5,
                total: 6,
            })
        );
        assert_eq!(stream, 6);
    }
}
