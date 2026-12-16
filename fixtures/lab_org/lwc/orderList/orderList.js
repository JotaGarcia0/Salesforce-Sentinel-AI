import { LightningElement, api, wire } from 'lwc';
import getMyOrders from '@salesforce/apex/OrderPortalController.getMyOrders';

export default class OrderList extends LightningElement {
    @api accountId; // account of the logged-in portal user, injected by the page

    orders = [];

    @wire(getMyOrders, { accountId: '$accountId' })
    wiredOrders({ data }) {
        if (data) {
            // UI-only restriction: hides orders of other accounts (NOT a security boundary)
            this.orders = data.filter((order) => order.AccountId === this.accountId);
        }
    }
}
