use audius_reward_manager::{
    error::AudiusProgramError,
    instruction::{EvaluateAttestationsArgs, Instructions},
    processor::Processor,
};
use borsh::BorshSerialize;
use solana_program::{program_error::ProgramError, pubkey::Pubkey};

#[test]
fn legacy_evaluate_attestations_is_disabled_before_account_access() {
    let instruction = Instructions::EvaluateAttestations(EvaluateAttestationsArgs {
        amount: 1,
        id: "existing-claim".to_string(),
        eth_recipient: [1; 20],
    });

    let result = Processor::process_instruction(
        &Pubkey::new_unique(),
        &[],
        &instruction.try_to_vec().unwrap(),
    );

    assert_eq!(
        result,
        Err(ProgramError::from(
            AudiusProgramError::LegacySettlementsDisabled
        ))
    );
}
