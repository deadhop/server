Feature: An account of its own
  deadhop should be given an account that no other wallet uses. When another
  wallet hands out the same addresses, its payments must not pay invoices, and
  the operator is told.

  Scenario: A payment from before the invoice does not pay it
    Given another wallet on the account was paid 50000 sats at the first address long ago
    When a new invoice for 20000 sats is made
    Then it has the first address
    And the new invoice has received 0 sats

  Scenario: A customer's payment still counts
    Given another wallet on the account was paid 50000 sats at the first address long ago
    When a new invoice for 20000 sats is made
    And the customer pays 20000 sats to it
    Then the new invoice has received 20000 sats

  Scenario: An account no other wallet uses passes the audit
    When the poller has looked at the chain
    Then the privacy audit finds "No other wallet hands out these addresses"

  Scenario: Another wallet handing out the next addresses is reported
    Given another wallet on the account was paid 7000 sats at the third address
    When the poller has looked at the chain
    Then the privacy audit finds "Another wallet uses this account"
