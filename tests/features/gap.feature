Feature: The gap limit a wallet needs
  deadhop hands out a new address for every invoice, paid or not, and a wallet
  stops looking after a run of unused addresses. The operator is told the
  smallest gap limit with which their wallet still finds every payment.

  Scenario: A payment after a run of unpaid invoices
    Given 30 invoices were never paid
    When an invoice for 20000 sats is paid and confirmed
    Then a wallet needs a gap limit of 31

  Scenario: A payment counts once it confirms
    Given 30 invoices were never paid
    When an invoice for 20000 sats is paid but not confirmed yet
    Then a wallet needs a gap limit of 32

  Scenario: Invoices after the last payment need room too
    Given an invoice for 20000 sats was paid
    And 30 invoices were never paid
    Then a wallet needs a gap limit of 31
