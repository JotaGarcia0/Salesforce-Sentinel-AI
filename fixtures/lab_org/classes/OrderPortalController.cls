// LAB FIXTURE - intentionally vulnerable. Synthetic "Acme Distribution" B2B portal. Do not deploy.
public with sharing class OrderPortalController {

    // VULN: tenant selector (accountId) comes from the browser; no CRUD/FLS; returns whole Order records
    @AuraEnabled(cacheable=true)
    public static List<Order> getMyOrders(Id accountId) {
        return [
            SELECT Id, OrderNumber, TotalAmount, Status, AccountId, Account.Name,
                   Cost__c, Margin__c, Discount__c, Internal_Notes__c, CreatedDate
            FROM Order
            WHERE AccountId = :accountId
            ORDER BY CreatedDate DESC
            LIMIT 50
        ];
    }

    // VULN: object-level Id from the browser, query lives in a helper (without sharing)
    @AuraEnabled
    public static Order getOrderDetail(Id orderId) {
        return OrderQueryService.fetchOrder(orderId);
    }

    // VULN: update by client-supplied Id, no ownership check
    @AuraEnabled
    public static void updateOrderStatus(Id orderId, String newStatus) {
        Order o = new Order(Id = orderId, Status = newStatus);
        update o;
    }

    // VULN: price, discount and quantity decided by the client and persisted as is
    @AuraEnabled
    public static Id placeOrder(Id accountId, Id productId, Integer quantity, Decimal unitPrice, Decimal discount) {
        try {
            Order o = new Order(AccountId = accountId, Status = 'Draft', EffectiveDate = Date.today());
            insert o;
            OrderItem oi = new OrderItem();
            oi.OrderId = o.Id;
            oi.Product2Id = productId;
            oi.Quantity = quantity;
            oi.UnitPrice = unitPrice;
            oi.Discount__c = discount;
            insert oi;
            return o.Id;
        } catch (Exception e) {
            throw new AuraHandledException(e.getMessage());
        }
    }
}
