// LAB FIXTURE - helper used by OrderPortalController. Runs in system context on purpose.
public without sharing class OrderQueryService {
    public static Order fetchOrder(Id orderId) {
        return [
            SELECT Id, OrderNumber, TotalAmount, Status, AccountId, Account.Name, Cost__c, Internal_Notes__c
            FROM Order
            WHERE Id = :orderId
        ];
    }
}
