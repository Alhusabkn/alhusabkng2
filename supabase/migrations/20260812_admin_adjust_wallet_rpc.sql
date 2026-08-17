/*
# GY DATA - Admin Direct Wallet Adjustment RPC

This RPC function allows Super Admin to directly adjust customer wallets
without going through the funding_requests flow.

IMPORTANT:
- Does not modify the purchase flow.
- Does not modify login.
- Atomic transaction: wallet credit + transaction creation happen together.
- Supports both 'fund' and 'refund' operations.
- Uses pessimistic locking to prevent double-processing.
*/

CREATE OR REPLACE FUNCTION admin_adjust_wallet(
  p_customer_phone text,
  p_amount numeric,
  p_adjustment_type text,
  p_reason text DEFAULT NULL,
  p_admin_phone text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_profile profiles%ROWTYPE;
  v_transaction transactions%ROWTYPE;
  v_new_balance numeric(12,2);
  v_final_amount numeric(12,2);
BEGIN

  /*
   * Validate adjustment type.
   */
  IF p_adjustment_type NOT IN ('fund', 'refund') THEN
    RAISE EXCEPTION
      'Invalid adjustment type: %. Must be fund or refund.',
      p_adjustment_type;
  END IF;

  /*
   * Validate amount.
   */
  IF p_amount <= 0 THEN
    RAISE EXCEPTION 'Amount must be greater than zero';
  END IF;

  /*
   * Lock the customer's profile.
   *
   * This is critical to prevent simultaneous adjustments
   * from double-crediting or double-debiting.
   */
  SELECT *
  INTO v_profile
  FROM profiles
  WHERE phone = p_customer_phone
  FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION
      'Customer profile not found for phone: %',
      p_customer_phone;
  END IF;

  /*
   * Calculate the new balance.
   */
  v_final_amount := ROUND(p_amount::numeric, 2);

  IF p_adjustment_type = 'fund' THEN
    v_new_balance := ROUND(
      (
        COALESCE(v_profile.wallet_balance, 0.00)
        + v_final_amount
      )::numeric,
      2
    );
  ELSE
    -- refund
    v_new_balance := ROUND(
      (
        COALESCE(v_profile.wallet_balance, 0.00)
        - v_final_amount
      )::numeric,
      2
    );

    /*
     * Prevent refunds that would create negative balance.
     */
    IF v_new_balance < 0 THEN
      RAISE EXCEPTION
        'Refund amount (%) exceeds wallet balance (%)',
        v_final_amount,
        COALESCE(v_profile.wallet_balance, 0.00);
    END IF;
  END IF;

  /*
   * Update the wallet balance.
   */
  UPDATE profiles
  SET
    wallet_balance = v_new_balance,
    updated_at = now()
  WHERE id = v_profile.id;

  /*
   * Create the corresponding adjustment transaction.
   *
   * Type is 'admin_adjustment' instead of 'funding' to distinguish
   * from normal funding flows.
   */
  INSERT INTO transactions (
    phone,
    type,
    service,
    product,
    amount,
    status,
    recipient,
    network,
    metadata
  )
  VALUES (
    p_customer_phone,
    'admin_adjustment',
    'wallet',
    CASE
      WHEN p_adjustment_type = 'fund' THEN 'Admin Wallet Fund'
      ELSE 'Admin Wallet Refund'
    END,
    v_final_amount,
    'success',
    p_customer_phone,
    NULL,
    jsonb_build_object(
      'adjustment_type', p_adjustment_type,
      'reason', p_reason,
      'admin_phone', p_admin_phone,
      'adjusted_at', now()::text
    )
  )
  RETURNING *
  INTO v_transaction;

  /*
   * Return success result.
   */
  RETURN jsonb_build_object(
    'success', true,
    'phone', p_customer_phone,
    'amount', v_final_amount,
    'adjustment_type', p_adjustment_type,
    'old_wallet_balance', COALESCE(v_profile.wallet_balance, 0.00),
    'new_wallet_balance', v_new_balance,
    'transaction_id', v_transaction.id,
    'transaction_reference', v_transaction.reference,
    'reason', p_reason
  );

END;
$$;


-- ============================================================
-- SECURITY
-- ============================================================

/*
 * This function changes wallet balances.
 *
 * It must NOT be executable by normal client roles.
 * The backend uses Supabase service_role to call it.
 */

REVOKE ALL
ON FUNCTION admin_adjust_wallet(text, numeric, text, text, text)
FROM PUBLIC;

REVOKE ALL
ON FUNCTION admin_adjust_wallet(text, numeric, text, text, text)
FROM anon;

REVOKE ALL
ON FUNCTION admin_adjust_wallet(text, numeric, text, text, text)
FROM authenticated;

GRANT EXECUTE
ON FUNCTION admin_adjust_wallet(text, numeric, text, text, text)
TO service_role;
